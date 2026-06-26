"""Kafka 消费者 worker 独立进程入口。

FastAPI 进程不承担长驻消费循环，本脚本作为独立进程运行消费者，
通过 consumer group 自动 rebalance 实现多副本分区消费。

用法::

    python -m app.workers.kafka_worker --group bgp-detector
    python -m app.workers.kafka_worker --group alert-processor
    python -m app.workers.kafka_worker --group roa-change-processor
    python -m app.workers.kafka_worker --group all

部署时每个 group 建议运行 ≥2 个副本以实现高可用（任一副本宕机，
分区自动 rebalance 到其他副本）。
"""

from __future__ import annotations

import argparse
import asyncio
import signal
import sys
from typing import Any

from app.core.logging import get_logger, setup_logging
from app.core.redis import close_redis, init_redis

logger = get_logger("app.kafka_worker")

# group_id → 消费者工厂映射，在 consumers 模块实现后填充
_CONSUMER_FACTORIES: dict[str, Any] = {}


def _load_consumers() -> None:
    """延迟加载消费者工厂，避免导入期依赖未就绪的服务。"""
    from app.services.consumers.alert_consumer import AlertConsumer
    from app.services.consumers.bgp_event_consumer import BGPEventConsumer
    from app.services.consumers.roa_change_consumer import ROAChangeConsumer

    _CONSUMER_FACTORIES["bgp-detector"] = BGPEventConsumer
    _CONSUMER_FACTORIES["alert-processor"] = AlertConsumer
    _CONSUMER_FACTORIES["roa-change-processor"] = ROAChangeConsumer


async def run_group(group_id: str) -> None:
    """运行指定 group 的消费者。

    Args:
        group_id: 消费者组标识，``all`` 则运行全部消费者
    """
    if not _CONSUMER_FACTORIES:
        _load_consumers()

    if group_id == "all":
        targets = list(_CONSUMER_FACTORIES.items())
    else:
        if group_id not in _CONSUMER_FACTORIES:
            logger.error("未知的消费者组", group=group_id)
            sys.exit(1)
        targets = [(group_id, _CONSUMER_FACTORIES[group_id])]

    # 初始化 Redis（消费者处理消息时可能用到）
    try:
        await init_redis()
    except Exception as e:
        logger.warning("Redis 初始化失败，消费者将以降级模式运行", error=str(e))

    consumers = [factory() for _, factory in targets]
    stop_event = asyncio.Event()

    def _signal_handler(signum: int) -> None:
        logger.info("收到停机信号，停止消费者", signal=signum, group=group_id)
        stop_event.set()

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, _signal_handler, sig)
        except (NotImplementedError, RuntimeError):
            pass

    tasks = [asyncio.create_task(_run_one(c, stop_event)) for c in consumers]
    logger.info("Kafka worker 已启动", group=group_id, consumers=len(consumers))

    await stop_event.wait()

    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)

    for c in consumers:
        try:
            await c.stop()
        except Exception as e:
            logger.warning("消费者停止异常", error=str(e))

    await close_redis()
    logger.info("Kafka worker 已停止", group=group_id)


async def _run_one(consumer: Any, stop_event: asyncio.Event) -> None:
    """运行单个消费者，异常退出后自动重启。"""
    backoff = 1
    while not stop_event.is_set():
        try:
            await consumer.start()
            backoff = 1
            await consumer.consume()
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.warning(
                "消费者异常退出，准备重启",
                consumer=type(consumer).__name__,
                error=str(e),
                backoff=backoff,
            )
        finally:
            try:
                await consumer.stop()
            except Exception:
                pass

        if stop_event.is_set():
            break
        try:
            await asyncio.sleep(backoff)
        except asyncio.CancelledError:
            raise
        backoff = min(backoff * 2, 30)


def main() -> None:
    """命令行入口。"""
    parser = argparse.ArgumentParser(description="RPKI 平台 Kafka 消费者 worker")
    parser.add_argument(
        "--group",
        required=True,
        help="消费者组：bgp-detector / alert-processor / roa-change-processor / all",
    )
    args = parser.parse_args()

    setup_logging()
    asyncio.run(run_group(args.group))


if __name__ == "__main__":
    main()
