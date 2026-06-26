"""RIPE RIS（Routing Information Service）数据采集器。

通过 RIS Live WebSocket 实时订阅 BGP 公告与撤路事件。

实现要点：

- ``connect`` 建立 WebSocket 连接并发送订阅请求。
- ``consume`` 为异步生成器，持续接收消息并解析为公告/撤路。
- 指数退避重连：``run`` 方法封装连接断开后的自动重连（1/2/4/8/16/30s 封顶）。
- 背压：``run`` 接收 ``queue`` 参数（``asyncio.Queue``），解析后放入队列，
  队列满时丢弃最旧消息并告警，避免下游慢消费拖垮采集。

参考文档：
- RIS Live: https://ris-live.ripe.net/
- RIS Live WebSocket: wss://ris-live.ripe.net/v1/ws/
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

import websockets
from structlog.stdlib import BoundLogger

from app.core.logging import get_logger
from app.services import bgp_parser

logger: BoundLogger = get_logger("app.ris_collector")

# RIS Live WebSocket 默认地址
DEFAULT_RIS_LIVE_URL = "wss://ris-live.ripe.net/v1/ws/"

# 重连退避序列（秒）：1/2/4/8/16/30，封顶 30
_RECONNECT_BACKOFF = [1, 2, 4, 8, 16, 30]

# 连接超时（秒）
_CONNECT_TIMEOUT = 30


class RIPERisCollector:
    """RIPE RIS Live 数据采集器。

    通过 WebSocket 连接 RIS Live 服务，实时订阅 BGP UPDATE 消息。
    """

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        """初始化 RIS 采集器。

        Args:
            config: 配置字典，支持以下键：
                - ``url``: RIS Live WebSocket URL（默认使用官方地址）
                - ``rrcs``: 订阅的 RRC 列表（如 ``[0, 1, 2]``）
                - ``prefixes``: 订阅的前缀列表
                - ``types``: 订阅的消息类型（如 ``["UPDATE"]``）
                - ``require``: 必须包含的字段
        """
        self._config = config or {}
        self._url: str = self._config.get("url", DEFAULT_RIS_LIVE_URL)
        self._rrcs: list[int] | None = self._config.get("rrcs")
        self._prefixes: list[str] | None = self._config.get("prefixes")
        self._types: list[str] = self._config.get("types", ["update"])
        self._require: list[str] | None = self._config.get("require")

        self._websocket: Any = None
        self._running: bool = False
        self._subscribed: bool = False

    async def connect(self) -> None:
        """连接 RIS Live WebSocket 服务并自动发送订阅请求。

        Raises:
            RuntimeError: 连接失败
        """
        logger.info("连接 RIS Live WebSocket", url=self._url)
        try:
            self._websocket = await asyncio.wait_for(
                websockets.connect(self._url, ping_interval=20, ping_timeout=20),
                timeout=_CONNECT_TIMEOUT,
            )
        except Exception as e:
            raise RuntimeError(f"RIS Live 连接失败: {e}") from e

        self._running = True
        await self.subscribe()
        logger.info("RIS Live 连接与订阅完成")

    async def subscribe(self, prefixes: list[str] | None = None) -> None:
        """订阅特定前缀的 BGP 公告。

        向 RIS Live 发送订阅请求，指定过滤条件。连接建立后自动调用。

        Args:
            prefixes: 要订阅的前缀列表，为 None 则使用初始化时配置的前缀
        """
        if prefixes is not None:
            self._prefixes = prefixes

        # RIS Live 订阅参数（见 https://ris-live.ripe.net/manual/）：
        # - rrcs: RRC 编号列表
        # - prefixes: 前缀过滤
        # - require: 必含字段
        # 注意：不传 type 字段（RIS Live 不支持按 BGP 消息类型过滤，type 字段
        # 会被拒绝为 "invalid"）。消费端按 msg_type 自行过滤 UPDATE。
        subscription: dict[str, Any] = {
            "type": "ris_subscribe",
            "data": {},
        }

        if self._rrcs is not None:
            subscription["data"]["rrcs"] = self._rrcs
        if self._prefixes is not None:
            subscription["data"]["prefixes"] = self._prefixes
        if self._require is not None:
            subscription["data"]["require"] = self._require

        if self._websocket is not None:
            await self._websocket.send(json.dumps(subscription))

        logger.info(
            "订阅 RIS Live 消息",
            rrcs=self._rrcs,
            prefixes=self._prefixes,
        )
        self._subscribed = True

    async def consume(self) -> AsyncIterator[dict[str, Any]]:
        """消费 RIS Live 消息并解析（异步生成器）。

        持续从 WebSocket 接收消息，解析 BGP UPDATE 并 yield 公告与撤路信息。
        调用方负责处理 ``ConnectionClosed`` 异常（通常通过 :meth:`run` 重连）。

        Yields:
            解析后的消息字典，包含 ``announcements`` 与 ``withdraws`` 列表
        """
        if not self._running or self._websocket is None:
            raise RuntimeError("采集器未启动，请先调用 connect()")

        logger.info("开始消费 RIS Live 消息")
        async for raw_message in self._websocket:
            try:
                message = json.loads(raw_message)
            except json.JSONDecodeError:
                logger.debug("RIS Live 消息 JSON 解析失败", raw=raw_message[:200])
                continue

            if message.get("type") != "ris_message":
                # ris_subscribe 确认、ris_error 等非数据消息跳过
                if message.get("type") == "ris_error":
                    logger.warning("RIS Live 订阅错误", data=message.get("data"))
                continue

            data = message.get("data")
            if not isinstance(data, dict):
                continue
            parsed = self._parse_ris_message(data)
            if parsed["announcements"] or parsed["withdraws"]:
                yield parsed

    async def run(
        self,
        queue: asyncio.Queue[dict[str, Any]],
        stop_event: asyncio.Event | None = None,
    ) -> None:
        """长驻运行：连接→订阅→消费→断线重连，解析结果放入队列。

        用于在 APScheduler 长驻任务或独立 asyncio task 中运行。
        多副本部署下，调用方应先通过 :mod:`runtime_state` 抢启动锁，
        抢到锁的副本才调用本方法。

        Args:
            queue: 解析结果队列。队列满时丢弃最旧消息并告警（背压）。
            stop_event: 停止信号，set() 后退出循环。None 则永不停止
                （依赖任务取消）。
        """
        backoff_idx = 0
        while stop_event is None or not stop_event.is_set():
            try:
                await self.connect()
                backoff_idx = 0  # 连接成功，重置退避
                async for parsed in self.consume():
                    if stop_event is not None and stop_event.is_set():
                        break
                    await self._enqueue(queue, parsed)
            except asyncio.CancelledError:
                logger.info("RIS Live 采集被取消，退出")
                raise
            except Exception as e:
                logger.warning(
                    "RIS Live 采集异常，准备重连",
                    error=str(e),
                    backoff=_RECONNECT_BACKOFF[min(backoff_idx, len(_RECONNECT_BACKOFF) - 1)],
                )
            finally:
                await self._safe_disconnect()

            if stop_event is not None and stop_event.is_set():
                break

            # 指数退避等待
            wait = _RECONNECT_BACKOFF[min(backoff_idx, len(_RECONNECT_BACKOFF) - 1)]
            backoff_idx += 1
            try:
                await asyncio.sleep(wait)
            except asyncio.CancelledError:
                raise

    async def _enqueue(
        self,
        queue: asyncio.Queue[dict[str, Any]],
        item: dict[str, Any],
    ) -> None:
        """将解析结果放入队列，满则丢弃最旧消息（背压）。"""
        try:
            queue.put_nowait(item)
        except asyncio.QueueFull:
            # 丢弃最旧消息腾出空间
            try:
                dropped = queue.get_nowait()
                logger.warning(
                    "RIS Live 队列背压，丢弃旧消息",
                    queue_size=queue.maxsize,
                    dropped_announcements=len(dropped.get("announcements", [])),
                )
            except asyncio.QueueEmpty:
                pass
            try:
                queue.put_nowait(item)
            except asyncio.QueueFull:
                logger.warning("RIS Live 队列仍满，丢弃当前消息")

    async def _safe_disconnect(self) -> None:
        """安全断开连接，吞掉异常。"""
        try:
            await self.disconnect()
        except Exception as e:
            logger.debug("RIS Live 断开异常（忽略）", error=str(e))

    def _parse_ris_message(self, data: dict[str, Any]) -> dict[str, Any]:
        """解析 RIS Live 消息。

        RIS Live 消息格式参考：https://ris-live.ripe.net/manual/

        Args:
            data: RIS Live 消息数据

        Returns:
            解析后的字典，包含 ``announcements`` 与 ``withdraws`` 列表
        """
        result: dict[str, Any] = {"announcements": [], "withdraws": []}

        # 提取基础信息
        timestamp = data.get("timestamp")
        peer = data.get("peer")
        peer_asn = data.get("peer_asn")
        rrc = data.get("rrc")

        # 解析路径属性
        raw_attributes = data.get("path") or {}
        if isinstance(raw_attributes, list):
            # RIS Live 中 path 字段为 AS 列表
            raw_attributes = {"as_path": raw_attributes}

        attributes = bgp_parser.parse_bgp_attributes(raw_attributes)
        if peer_asn is not None and "as_path" not in attributes:
            # 使用 peer_asn 作为 origin_as 的回退
            attributes["as_path"] = [int(peer_asn)]

        # 解析公告
        announcements = data.get("announcements", [])
        if isinstance(announcements, list):
            for ann in announcements:
                prefixes = ann.get("prefixes", [])
                for prefix in prefixes:
                    family, length, _ = bgp_parser.parse_prefix(prefix)
                    result["announcements"].append(
                        {
                            "prefix": bgp_parser.normalize_prefix(prefix),
                            "prefix_family": family,
                            "prefix_length": length,
                            "origin_as": (
                                attributes["as_path"][-1] if attributes.get("as_path") else None
                            ),
                            "as_path": attributes.get("as_path", []),
                            "next_hop": ann.get("next_hop") or attributes.get("next_hop"),
                            "communities": attributes.get("communities", []),
                            "large_communities": attributes.get("large_communities", []),
                            "med": attributes.get("med"),
                            "local_pref": attributes.get("local_pref"),
                            "timestamp": timestamp,
                            "peer": peer,
                            "rrc": rrc,
                            "address_family": family,
                        }
                    )

        # 解析撤路
        withdraws = data.get("withdraws", [])
        if isinstance(withdraws, list):
            for prefix in withdraws:
                if isinstance(prefix, str):
                    family, length, _ = bgp_parser.parse_prefix(prefix)
                    result["withdraws"].append(
                        {
                            "prefix": bgp_parser.normalize_prefix(prefix),
                            "prefix_family": family,
                            "prefix_length": length,
                            "timestamp": timestamp,
                            "peer": peer,
                            "rrc": rrc,
                        }
                    )

        return result

    async def disconnect(self) -> None:
        """断开 RIS Live WebSocket 连接。"""
        self._running = False
        self._subscribed = False

        if self._websocket is not None:
            try:
                await self._websocket.close()
            except Exception as e:
                logger.debug("RIS Live 关闭异常（忽略）", error=str(e))
            self._websocket = None

        logger.info("断开 RIS Live WebSocket 连接")

    @property
    def is_running(self) -> bool:
        """采集器是否正在运行。"""
        return self._running

    @property
    def is_subscribed(self) -> bool:
        """是否已订阅。"""
        return self._subscribed
