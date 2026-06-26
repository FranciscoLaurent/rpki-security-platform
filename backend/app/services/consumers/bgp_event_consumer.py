"""BGP 事件消费者。

消费 ``bgp-events`` topic 的 BGP 公告/撤路事件，依次调用 6 类路由安全
检测器，命中异常时将告警事件发布到 ``alert-events`` topic，由
:class:`AlertConsumer` 落库与推送。

数据流：BGP 采集器 → bgp-events topic → 本消费者 → 检测器 →
alert-events topic → AlertConsumer → 落库 + 通知。

检测器均为 ``async def(db, announcement: BGPAnnouncement) -> Result``，
需数据库会话与 BGPAnnouncement 对象。本消费者在处理每条事件时开 db
session，将事件 dict 构造为 BGPAnnouncement 临时实例后调用检测器。
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from app.core.database import async_session_factory
from app.core.kafka import KafkaService, Topics, get_kafka_producer
from app.core.kafka_async import AsyncConsumer
from app.core.logging import get_logger
from app.models.bgp import BGPAnnouncement
from app.services.detection import (
    detect_moas,
    detect_origin_as_hijack,
    detect_path_anomaly,
    detect_route_leak,
    detect_rpki_invalid_propagation,
    detect_subprefix_hijack,
    detect_withdraw_flap,
)

logger = get_logger("app.consumers.bgp_event")


class BGPEventConsumer(AsyncConsumer):
    """BGP 事件消费者：检测器链 → 告警事件发布。"""

    def __init__(self) -> None:
        super().__init__(
            topic=Topics.BGP_EVENTS,
            group_id="bgp-detector",
        )
        self._kafka_service: KafkaService | None = None

    async def process_message(self, message: dict[str, Any]) -> None:
        """处理单条 BGP 事件：跑检测器链，命中发告警事件。

        Args:
            message: BGP 事件，含 ``announcements`` 与 ``withdraws`` 列表
        """
        if self._kafka_service is None:
            try:
                self._kafka_service = KafkaService(get_kafka_producer())
            except RuntimeError:
                logger.warning("Kafka 生产者不可用，告警事件无法发布")
                return

        announcements = message.get("announcements", []) or []
        withdraws = message.get("withdraws", []) or []
        peer = message.get("peer")
        source = message.get("source", "unknown")

        async with async_session_factory() as db:
            for ann in announcements:
                await self._detect_announcement(db, ann, peer, source)

            for wdr in withdraws:
                await self._detect_withdraw(db, wdr, peer, source)

    async def _detect_announcement(
        self,
        db: Any,
        ann: dict[str, Any],
        peer: str | None,
        source: str,
    ) -> None:
        """对单条公告跑全部检测器，命中则发布告警事件。"""
        prefix = ann.get("prefix")
        if not prefix:
            return

        announcement = self._to_bgp_announcement(ann, peer, source)
        alerts: list[dict[str, Any]] = []

        # 依次跑 6 类检测器，命中（is_detected=True）则构造告警
        detectors = [
            (detect_origin_as_hijack, "origin_as_hijack"),
            (detect_subprefix_hijack, "subprefix_hijack"),
            (detect_moas, "moas"),
            (detect_route_leak, "route_leak"),
            (detect_path_anomaly, "path_anomaly"),
            (detect_rpki_invalid_propagation, "rpki_invalid"),
        ]

        for detector, alert_type in detectors:
            try:
                result = await detector(db, announcement)
                if result and getattr(result, "is_detected", False):
                    alerts.append(self._build_alert(result, alert_type, ann))
            except Exception as e:
                logger.debug(
                    "检测器执行异常",
                    detector=alert_type,
                    prefix=prefix,
                    error=str(e),
                )

        # 发布命中的告警事件
        for alert in alerts:
            alert["peer"] = peer
            alert["source"] = source
            alert["raw_announcement"] = ann
            self._kafka_service.send_event(Topics.ALERT_EVENTS, key=prefix, value=alert)

        if alerts:
            logger.info(
                "BGP 事件触发告警",
                prefix=prefix,
                origin_as=ann.get("origin_as"),
                peer=peer,
                alerts=len(alerts),
            )

    async def _detect_withdraw(
        self,
        db: Any,
        wdr: dict[str, Any],
        peer: str | None,
        source: str,
    ) -> None:
        """对撤路事件跑撤路震荡检测器。"""
        prefix = wdr.get("prefix")
        if not prefix:
            return
        announcement = self._to_bgp_announcement(wdr, peer, source)
        try:
            result = await detect_withdraw_flap(db, announcement)
            if result and getattr(result, "is_detected", False):
                alert = self._build_alert(result, "withdraw_flap", wdr)
                alert["peer"] = peer
                alert["source"] = source
                if self._kafka_service is not None:
                    self._kafka_service.send_event(
                        Topics.ALERT_EVENTS, key=prefix, value=alert
                    )
        except Exception as e:
            logger.debug("撤路震荡检测异常", error=str(e))

    def _to_bgp_announcement(
        self,
        ann: dict[str, Any],
        peer: str | None,
        source: str,
    ) -> BGPAnnouncement:
        """将事件 dict 构造为 BGPAnnouncement 临时实例供检测器使用。

        不落库，仅内存对象。检测器通过属性访问 prefix/origin_as/as_path 等。
        """
        ts = ann.get("timestamp")
        if isinstance(ts, str):
            try:
                ts = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            except ValueError:
                ts = datetime.utcnow()
        elif ts is None:
            ts = datetime.utcnow()

        return BGPAnnouncement(
            prefix=ann.get("prefix", ""),
            prefix_family=ann.get("prefix_family", 4),
            prefix_length=ann.get("prefix_length", 0),
            origin_as=ann.get("origin_as"),
            as_path=ann.get("as_path"),
            next_hop=ann.get("next_hop"),
            communities=ann.get("communities"),
            timestamp=ts,
            address_family=ann.get("address_family", 4),
        )

    def _build_alert(
        self,
        detection_result: Any,
        alert_type: str,
        ann: dict[str, Any],
    ) -> dict[str, Any]:
        """从检测结果构造告警事件 payload。

        检测结果 dataclass 字段：is_detected/alert_type/severity/description/
        confidence/evidence 等，按需提取。
        """
        prefix = ann.get("prefix", "")
        return {
            "alert_type": getattr(detection_result, "alert_type", alert_type),
            "title": getattr(detection_result, "description", f"{alert_type}: {prefix}")[:200],
            "description": getattr(detection_result, "description", ""),
            "prefix": prefix,
            "origin_as": ann.get("origin_as"),
            "as_path": ann.get("as_path") or [],
            "severity": getattr(detection_result, "severity", "P3"),
            "confidence": float(getattr(detection_result, "confidence", 0.8)),
            "risk_score": float(getattr(detection_result, "risk_score", 0.5)),
            "evidence": getattr(detection_result, "evidence", None),
            "first_seen_at": ann.get("timestamp"),
            "last_seen_at": ann.get("timestamp"),
        }


__all__ = ["BGPEventConsumer"]
