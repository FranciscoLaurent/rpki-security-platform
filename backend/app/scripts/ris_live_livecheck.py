"""RIS Live 联网真实验证脚本。

连接真实 RIPE RIS Live WebSocket（wss://ris-live.ripe.net/v1/ws/），
订阅 1.1.1.0/24 前缀，接收并解析真实 BGP UPDATE 消息，验证：

1. WebSocket 连接与订阅成功
2. 能收到真实 ris_message
3. _parse_ris_message 正确解析出 announcements/withdraws
4. 解析结果字段完整（prefix/origin_as/as_path 等）

用法::

    python -m app.scripts.ris_live_livecheck
    python -m app.scripts.ris_live_livecheck --prefix 8.8.8.0/24 --max 20
"""

from __future__ import annotations

import argparse
import asyncio
from typing import Any

from app.services.ripe_ris_collector import RIPERisCollector


async def main(prefix: str, max_messages: int, timeout: int) -> None:
    """连接 RIS Live，解析真实 BGP 消息。

    Args:
        prefix: 订阅前缀
        max_messages: 收到多少条消息后退出
        timeout: 最长等待秒数
    """
    print("=" * 60)
    print("RIS Live 联网真实验证")
    print(f"  订阅前缀: {prefix}")
    print(f"  目标消息数: {max_messages}")
    print(f"  超时: {timeout}s")
    print("=" * 60)

    collector = RIPERisCollector({"prefixes": [prefix], "types": ["update"]})
    queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=1000)
    stop_event = asyncio.Event()

    # 后台运行采集器
    task = asyncio.create_task(collector.run(queue, stop_event))

    received = 0
    total_announcements = 0
    total_withdraws = 0
    sample: dict[str, Any] | None = None

    print("\n[1] 等待真实 BGP 消息...\n")

    try:
        async def _consume() -> None:
            nonlocal received, total_announcements, total_withdraws, sample
            while received < max_messages:
                try:
                    parsed = await asyncio.wait_for(queue.get(), timeout=2.0)
                except TimeoutError:
                    if stop_event.is_set():
                        return
                    continue
                received += 1
                anns = parsed.get("announcements", [])
                wdrs = parsed.get("withdraws", [])
                total_announcements += len(anns)
                total_withdraws += len(wdrs)
                if sample is None and anns:
                    sample = anns[0]
                # 进度输出
                if anns:
                    a = anns[0]
                    print(
                        f"  [{received}/{max_messages}] UPDATE  prefix={a.get('prefix')} "
                        f"origin_as={a.get('origin_as')} as_path={a.get('as_path')}"
                    )
                elif wdrs:
                    w = wdrs[0]
                    print(f"  [{received}/{max_messages}] WITHDRAW prefix={w.get('prefix')}")

        await asyncio.wait_for(_consume(), timeout=timeout)
    except TimeoutError:
        print(f"\n[!] {timeout}s 超时，已收到 {received} 条消息")
    finally:
        stop_event.set()
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    print("\n" + "=" * 60)
    print("验证结果汇总")
    print("=" * 60)
    print(f"  收到消息数: {received}")
    print(f"  解析出公告数: {total_announcements}")
    print(f"  解析出撤路数: {total_withdraws}")

    if sample:
        print("\n[2] 公告样本字段完整性检查：")
        required_fields = ["prefix", "prefix_family", "prefix_length", "origin_as", "as_path", "timestamp"]
        for field in required_fields:
            val = sample.get(field)
            status = "OK" if val is not None else "MISSING"
            print(f"    {field}: {status} = {val}")

    # 判定
    success = received > 0 and total_announcements + total_withdraws > 0
    print("\n" + "=" * 60)
    if success:
        print("✓ RIS Live 联网验证通过：采集器+解析器真实工作")
    else:
        print("✗ 验证未通过：未收到有效消息（可能网络受限）")
    print("=" * 60)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="RIS Live 联网验证")
    parser.add_argument("--prefix", default="1.1.1.0/24", help="订阅前缀")
    parser.add_argument("--max", type=int, default=10, help="目标消息数")
    parser.add_argument("--timeout", type=int, default=60, help="最长等待秒数")
    args = parser.parse_args()
    asyncio.run(main(args.prefix, args.max, args.timeout))
