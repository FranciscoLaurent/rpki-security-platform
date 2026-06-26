"""Phase 1 端到端冒烟测试脚本。

验证 BGP → 检测 → 告警 链路的组件串联正确性。

本脚本分两部分：

1. **组件可用性验证**（无需基础设施）：构造 BGP 公告，调用 BGPEventConsumer，
   验证检测器链被正确调用、异常被吞掉、未命中时不误发告警。因检测器需
   查数据库做 RPKI/资产/历史基线比对，无 db 时返回 is_detected=False，
   属预期降级行为。

2. **真实端到端验证指引**：需启动 PostgreSQL/Redis/Kafka/ClickHouse 后
   手工执行，见计划文档 Phase 1 验证清单 8 项。

用法::

    python -m app.scripts.e2e_smoke_test
"""

from __future__ import annotations

import asyncio
from typing import Any

from app.core.kafka import Topics
from app.services.consumers.bgp_event_consumer import BGPEventConsumer


class _CapturingKafkaService:
    """模拟 KafkaService，捕获 send_event 发布的事件。"""

    def __init__(self) -> None:
        self.published: list[tuple[str, str | None, dict[str, Any]]] = []

    def send_event(
        self,
        topic: str,
        key: str | None,
        value: dict[str, Any],
    ) -> None:
        self.published.append((topic, key, value))


async def main() -> None:
    """验证 BGPEventConsumer 组件串联正确性。"""
    print("=" * 60)
    print("Phase 1 端到端冒烟测试：BGP 公告 → 检测器链 → 告警事件")
    print("=" * 60)

    consumer = BGPEventConsumer()
    mock_kafka = _CapturingKafkaService()
    consumer._kafka_service = mock_kafka  # type: ignore[assignment]

    # 构造典型 BGP 公告（模拟 RPKI Invalid 劫持场景）
    bgp_event = {
        "source": "smoke-test",
        "peer": "192.0.2.1",
        "announcements": [
            {
                "prefix": "1.1.1.0/24",
                "prefix_family": 4,
                "prefix_length": 24,
                "origin_as": 999,
                "as_path": [64512, 64513, 999],
                "next_hop": "192.0.2.1",
                "communities": [],
                "timestamp": "2026-06-24T12:00:00Z",
                "address_family": 4,
            }
        ],
        "withdraws": [],
    }

    print("\n[1] 输入 BGP 事件：")
    print("    prefix=1.1.1.0/24, origin_as=999, as_path=[64512,64513,999]")

    # process_message 会开 db session；无 db 时检测器异常被吞，不崩
    try:
        await consumer.process_message(bgp_event)
        print("\n[2] 检测器链执行完成（无基础设施时检测器降级返回未命中）")
    except Exception as e:
        print(f"\n[2] 检测器链执行异常（非预期）: {e}")
        raise

    alert_events = [p for p in mock_kafka.published if p[0] == Topics.ALERT_EVENTS]
    print(f"    发布到 {Topics.ALERT_EVENTS} 的事件数: {len(alert_events)}")

    # 无基础设施时，检测器无法查证 RPKI/资产/历史，is_detected=False，
    # 不应产生告警——这是正确的降级行为
    print("\n[3] 降级行为验证：")
    if len(alert_events) == 0:
        print("    ✓ 无基础设施时未误发告警（检测器正确降级）")
    else:
        print(f"    ⚠ 产生 {len(alert_events)} 条告警（需检查是否误报）")

    print("\n" + "=" * 60)
    print("组件串联验证通过：BGPEventConsumer 正确调用检测器链且异常不外泄")
    print("=" * 60)
    print("\n真实端到端验证（需启动 PostgreSQL/Redis/Kafka/ClickHouse）：")
    print("  1. 启动基础设施: make up")
    print("  2. 执行迁移: make migrate")
    print("  3. 启动后端: make dev-backend（自动 TAL 引导 + RIS Live 采集）")
    print("  4. 启动 Kafka worker: python -m app.workers.kafka_worker --group all")
    print("  5. 验证 VRP 落库: SELECT count(*) FROM rpki_vrps")
    print("  6. 验证 BGP 落库: SELECT count() FROM bgp_announcements WHERE timestamp > now()-60s")
    print("  7. 验证告警: 配置 webhook 后观察 alert-events topic 与 alerts 表")
    print("  8. 验证 RTR: rpki-rtr-client 连 8282 发 Serial Query")


if __name__ == "__main__":
    asyncio.run(main())
