"""基于 aiokafka 的异步 Kafka 消费者基类。

相比 :class:`app.core.kafka.BaseConsumer`（kafka-python 同步 poll + to_thread），
本模块用 aiokafka 原生 async API，避免线程池开销，高吞吐场景更优。

接口与 ``BaseConsumer`` 对齐（``start`` / ``consume`` / ``stop`` /
``process_message``），子类可无缝迁移。生产者仍用 kafka-python（同步，
在 FastAPI 进程通过 to_thread 初始化），本模块只替代消费者侧。
"""

from __future__ import annotations

import abc
import asyncio
import json
from typing import Any

from aiokafka import AIOKafkaConsumer
from structlog.stdlib import BoundLogger

from app.core.config import settings
from app.core.logging import get_logger


class AsyncConsumer(abc.ABC):
    """基于 aiokafka 的异步 Kafka 消费者基类。

    子类实现 :meth:`process_message` 处理消息。消费者以 consumer group
    方式订阅 topic，多副本部署靠 group 自动 rebalance 分区，无需外部协调。
    """

    def __init__(
        self,
        topic: str | list[str],
        group_id: str,
        bootstrap_servers: str | None = None,
    ) -> None:
        """初始化消费者。

        Args:
            topic: 订阅的 topic（单个或列表）
            group_id: consumer group ID，同 group 多副本自动分区
            bootstrap_servers: Kafka 地址，None 用配置默认值
        """
        self._topic = topic
        self._group_id = group_id
        self._bootstrap_servers = (
            bootstrap_servers or settings.KAFKA_BOOTSTRAP_SERVERS
        )
        self._consumer: AIOKafkaConsumer | None = None
        self._running = False
        self._logger: BoundLogger = get_logger(f"app.kafka.consumer.{group_id}")

    async def start(self) -> None:
        """创建并启动 AIOKafkaConsumer。"""
        self._consumer = AIOKafkaConsumer(
            self._topic,
            bootstrap_servers=self._bootstrap_servers,
            group_id=self._group_id,
            auto_offset_reset="earliest",
            enable_auto_commit=False,
            value_deserializer=_deserialize_value,
            key_deserializer=_deserialize_key,
        )
        await self._consumer.start()
        self._running = True
        topics = self._topic if isinstance(self._topic, str) else ", ".join(self._topic)
        self._logger.info(
            "异步 Kafka 消费者已启动",
            topic=topics,
            group_id=self._group_id,
        )

    async def consume(self) -> None:
        """异步消费消息循环。

        阻塞运行直到 :meth:`stop` 被调用或任务被取消。每条消息处理后手动
        提交偏移量；处理异常时记录日志但不提交（下次重新消费）。
        """
        if self._consumer is None:
            raise RuntimeError("消费者未启动，请先调用 start()")

        try:
            async for record in self._consumer:
                if not self._running:
                    break
                try:
                    await self.process_message(record.value)
                    await self._consumer.commit()
                except asyncio.CancelledError:
                    raise
                except Exception as e:
                    self._logger.error(
                        "消息处理失败",
                        topic=record.topic,
                        partition=record.partition,
                        offset=record.offset,
                        error=str(e),
                        exc_info=True,
                    )
        except asyncio.CancelledError:
            self._logger.info("消费者被取消，退出循环")
            raise

    @abc.abstractmethod
    async def process_message(self, message: dict[str, Any]) -> None:
        """处理消息的抽象方法，子类必须实现。

        Args:
            message: 消息内容（已反序列化为字典）
        """
        ...

    async def stop(self) -> None:
        """停止消费者，释放资源。"""
        self._running = False
        if self._consumer is not None:
            try:
                await self._consumer.stop()
            except Exception as e:
                self._logger.warning("消费者停止异常（忽略）", error=str(e))
            self._consumer = None
            self._logger.info("异步 Kafka 消费者已停止")


def _deserialize_value(value: bytes | None) -> dict[str, Any] | None:
    """将字节串反序列化为字典。"""
    if value is None:
        return None
    return json.loads(value.decode("utf-8"))


def _deserialize_key(key: bytes | None) -> str | None:
    """将字节串反序列化为字符串键。"""
    if key is None:
        return None
    return key.decode("utf-8")


__all__ = ["AsyncConsumer"]
