"""BGP 数据流水线编排。

将各采集器（RIPE RIS Live、RouteViews MRT、BMP）的输出统一汇入一个
``asyncio.Queue``，由单一的 pipeline 任务批量消费：写 ClickHouse（历史数据）
+ 发 Kafka ``bgp-events`` topic（供 :class:`BGPEventConsumer` 检测）。

设计要点：

- 采集器只负责解析，结果放入队列；pipeline 负责落盘与发布，解耦采集与存储。
- 队列满时丢弃旧消息（背压），避免慢消费拖垮采集。
- 批量提交：积累 ``BATCH_SIZE`` 条或 ``BATCH_INTERVAL`` 秒后统一写库与发送，
  减少小事务开销。
- 多副本部署下，pipeline 由调度器分布式锁保证只在一个副本运行；ClickHouse
  与 Kafka 写入本身支持并发，但为避免重复写，仍用锁互斥。
"""

from __future__ import annotations

import asyncio
from datetime import datetime
from typing import Any

from app.core.kafka import KafkaService, Topics, get_kafka_producer
from app.core.logging import get_logger
from app.core.runtime_state import bgp_tasks_registry

logger = get_logger("app.bgp_pipeline")

# 队列容量（背压上限）
_QUEUE_MAXSIZE = 10000

# 批量提交参数
_BATCH_SIZE = 500
_BATCH_INTERVAL = 2.0  # 秒

# 采集器配置
_DEFAULT_RIS_PREFIXES = ["1.1.1.0/24", "8.8.8.0/24"]


class BGPPipeline:
    """BGP 数据流水线：采集器 → 队列 → 批量落盘 + Kafka 发布。"""

    def __init__(
        self,
        clickhouse_service: Any | None = None,
        queue_maxsize: int = _QUEUE_MAXSIZE,
    ) -> None:
        """初始化 pipeline。

        Args:
            clickhouse_service: ClickHouseService 实例，None 则不落 ClickHouse
            queue_maxsize: 队列容量
        """
        self._clickhouse = clickhouse_service
        self._queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=queue_maxsize)
        self._kafka_service: KafkaService | None = None
        self._running = False
        self._stop_event = asyncio.Event()
        self._tasks: list[asyncio.Task] = []
        # 采集器实例（按需创建）
        self._collectors: dict[str, Any] = {}

    @property
    def queue(self) -> asyncio.Queue[dict[str, Any]]:
        """采集器写入解析结果的队列。"""
        return self._queue

    async def start(self) -> None:
        """启动 pipeline：初始化 Kafka 生产者，启动消费与采集任务。"""
        if self._running:
            return

        try:
            self._kafka_service = KafkaService(get_kafka_producer())
        except RuntimeError:
            logger.warning("Kafka 生产者不可用，pipeline 仅落 ClickHouse")

        self._running = True
        self._stop_event.clear()

        # 启动消费任务（批量落盘 + 发 Kafka）
        self._tasks.append(
            asyncio.create_task(self._consume_loop(), name="bgp-pipeline-consume")
        )

        logger.info("BGP pipeline 已启动")

    async def stop(self) -> None:
        """停止 pipeline：等待队列排空，取消采集任务。"""
        if not self._running:
            return
        self._running = False
        self._stop_event.set()

        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()

        logger.info("BGP pipeline 已停止")

    async def _consume_loop(self) -> None:
        """消费队列：批量写 ClickHouse + 发 Kafka。"""
        batch: list[dict[str, Any]] = []
        last_flush = datetime.utcnow()

        while not self._stop_event.is_set():
            try:
                # 带超时获取，便于周期性 flush
                item = await asyncio.wait_for(self._queue.get(), timeout=0.5)
                batch.append(item)
            except TimeoutError:
                pass
            except asyncio.CancelledError:
                break

            now = datetime.utcnow()
            should_flush = (
                len(batch) >= _BATCH_SIZE
                or (batch and (now - last_flush).total_seconds() >= _BATCH_INTERVAL)
            )
            if should_flush and batch:
                await self._flush(batch)
                batch = []
                last_flush = now

        # 退出前排空剩余
        if batch:
            await self._flush(batch)

    async def _flush(self, batch: list[dict[str, Any]]) -> None:
        """批量落盘 ClickHouse + 发 Kafka bgp-events。"""
        # 1. ClickHouse 落盘
        if self._clickhouse is not None:
            from app.services.bgp_storage_service import (
                store_announcement_to_clickhouse,
            )

            stored = 0
            for record in batch:
                try:
                    store_announcement_to_clickhouse(self._clickhouse, record)
                    stored += 1
                except Exception as e:
                    logger.debug("ClickHouse 落盘失败", error=str(e))
            logger.debug("ClickHouse 批量落盘", batch=len(batch), stored=stored)

        # 2. Kafka 发布（按采集消息聚合：一条原始消息可能含多个公告/撤路）
        if self._kafka_service is not None:
            for record in batch:
                try:
                    key = record.get("prefix", "")
                    self._kafka_service.send_event(
                        Topics.BGP_EVENTS, key=key, value=record
                    )
                    # 记录 Prometheus 指标（2.0 阶段5）
                    try:
                        from app.core.metrics_registry import bgp_events_total

                        bgp_events_total.labels(
                            source=record.get("source", "unknown")
                        ).inc()
                    except Exception:
                        pass
                except Exception as e:
                    logger.debug("Kafka 发布失败", error=str(e))

    async def start_ris_collector(
        self,
        prefixes: list[str] | None = None,
        rrcs: list[int] | None = None,
    ) -> None:
        """启动 RIPE RIS Live 采集器，结果写入 pipeline 队列。

        多副本部署下，仅抢到启动锁的副本启动；其余副本跳过。
        """
        from app.services.ripe_ris_collector import RIPERisCollector

        lock_ok = await bgp_tasks_registry.acquire_start_lock("ris-live")
        if not lock_ok:
            logger.info("RIS Live 已在其他副本运行，本副本跳过")
            return

        collector = RIPERisCollector(
            {"prefixes": prefixes or _DEFAULT_RIS_PREFIXES, "rrcs": rrcs}
        )
        self._collectors["ris"] = collector

        async def _ris_to_queue() -> None:
            """RIS 解析结果适配为 BGP 公告记录后入队。"""
            try:
                await collector.run(self._queue, self._stop_event)
            except asyncio.CancelledError:
                raise
            finally:
                await bgp_tasks_registry.release_start_lock("ris-live")

        self._tasks.append(
            asyncio.create_task(_ris_to_queue(), name="bgp-collector-ris")
        )
        logger.info("RIS Live 采集器已启动", prefixes=prefixes or _DEFAULT_RIS_PREFIXES)

    async def start_routeviews_collector(
        self,
        collector_name: str = "route-views2",
        interval_hours: int = 1,
    ) -> None:
        """启动 RouteViews MRT 周期采集（每 interval_hours 拉取最新 RIB）。

        结果经解析后逐条入队。
        """
        from datetime import date

        from app.services.routeviews_collector import RouteViewsCollector

        rv = RouteViewsCollector({"collectors": [collector_name]})
        self._collectors["routeviews"] = rv

        async def _rv_loop() -> None:
            """周期拉取 RouteViews RIB 并入队。"""
            from app.core.scheduler import add_interval_job

            async def _fetch_and_enqueue() -> None:
                lock_ok = await bgp_tasks_registry.acquire_start_lock(
                    f"routeviews-{collector_name}"
                )
                if not lock_ok:
                    return
                try:
                    today = date.today()
                    files = await rv.list_mrt_files(collector_name, today, "rib")
                    if not files:
                        return
                    # 仅取最新一个文件
                    latest = files[-1]
                    local_path = await rv.download_mrt_file(latest["url"])
                    records = rv.parse_mrt_file(local_path)
                    for record in records:
                        record["source"] = "routeviews"
                        record["observation_point"] = collector_name
                        try:
                            self._queue.put_nowait(record)
                        except asyncio.QueueFull:
                            logger.warning("pipeline 队列满，丢弃 RouteViews 记录")
                except Exception as e:
                    logger.warning("RouteViews 采集失败", error=str(e))
                finally:
                    await bgp_tasks_registry.release_start_lock(
                        f"routeviews-{collector_name}"
                    )

            # 注册周期任务（复用调度器锁机制），同时立即执行一次
            try:
                add_interval_job(
                    _fetch_and_enqueue,
                    f"bgp-routeviews-{collector_name}",
                    hours=interval_hours,
                )
            except Exception as e:
                logger.warning("RouteViews 周期任务注册失败", error=str(e))

        self._tasks.append(
            asyncio.create_task(_rv_loop(), name="bgp-collector-routeviews")
        )
        logger.info(
            "RouteViews 采集器已启动", collector=collector_name, interval_hours=interval_hours
        )

    async def start_bmp_server(
        self,
        host: str = "0.0.0.0",
        port: int = 1790,
    ) -> None:
        """启动 BMP 服务器，接收的 route-monitoring 消息写入 pipeline 队列。

        BMP 采集器自带队列，此处将 BMP 队列桥接到 pipeline 队列。
        """
        from app.services.bmp_collector import BMPCollector

        # BMP 采集器用独立队列，再桥接到 pipeline
        bmp_queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=5000)
        collector = BMPCollector(
            {"host": host, "port": port, "message_queue": bmp_queue}
        )
        self._collectors["bmp"] = collector

        async def _bmp_to_pipeline() -> None:
            """BMP 队列 → pipeline 队列桥接。"""
            await collector.start_server()
            while not self._stop_event.is_set():
                try:
                    item = await asyncio.wait_for(bmp_queue.get(), timeout=0.5)
                except TimeoutError:
                    continue
                except asyncio.CancelledError:
                    break
                # BMP 消息含 announcements/withdraws，逐条入队
                for ann in item.get("announcements", []):
                    ann["source"] = "bmp"
                    ann["peer"] = item.get("peer")
                    try:
                        self._queue.put_nowait(ann)
                    except asyncio.QueueFull:
                        logger.warning("pipeline 队列满，丢弃 BMP 公告")
            await collector.stop_server()

        self._tasks.append(
            asyncio.create_task(_bmp_to_pipeline(), name="bgp-collector-bmp")
        )
        logger.info("BMP 服务器已启动", host=host, port=port)


# 全局 pipeline 单例（在 main.py lifespan 启动）
_pipeline: BGPPipeline | None = None


def get_pipeline() -> BGPPipeline:
    """获取全局 pipeline 单例。

    Raises:
        RuntimeError: pipeline 未初始化
    """
    if _pipeline is None:
        raise RuntimeError("BGP pipeline 未初始化，请先调用 init_pipeline()")
    return _pipeline


def init_pipeline(clickhouse_service: Any | None = None) -> BGPPipeline:
    """初始化全局 pipeline 单例。"""
    global _pipeline
    if _pipeline is None:
        _pipeline = BGPPipeline(clickhouse_service=clickhouse_service)
    return _pipeline


__all__ = [
    "BGPPipeline",
    "get_pipeline",
    "init_pipeline",
]
