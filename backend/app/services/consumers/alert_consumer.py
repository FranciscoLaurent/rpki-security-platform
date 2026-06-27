"""告警事件消费者。

消费 ``alert-events`` topic 的告警事件（由 :class:`BGPEventConsumer` 发布），
落库到 ``alerts`` 表，并通过 :func:`event_publisher.publish_event` 推送到
已配置的 webhook / syslog / kafka 通道。

数据流：alert-events topic → 本消费者 → alert_service.create_alert（落库）
+ event_publisher.publish_event（推送）。
"""

from __future__ import annotations

from typing import Any

from app.core.database import async_session_factory
from app.core.kafka import Topics
from app.core.kafka_async import AsyncConsumer
from app.core.logging import get_logger
from app.services.alert_service import create_alert
from app.services.event_publisher import publish_event

logger = get_logger("app.consumers.alert")

# 告警事件推送通道（webhook 已真实，syslog/kafka 视配置启用）
_ALERT_CHANNELS = ["webhook", "syslog", "kafka"]


class AlertConsumer(AsyncConsumer):
    """告警事件消费者：落库 + 多通道推送。"""

    def __init__(self) -> None:
        super().__init__(
            topic=Topics.ALERT_EVENTS,
            group_id="alert-processor",
        )

    async def process_message(self, message: dict[str, Any]) -> None:
        """处理单条告警事件：落库并推送通知。

        Args:
            message: 告警事件，字段对齐 :func:`alert_service.create_alert` 入参
        """
        async with async_session_factory() as db:
            try:
                alert = await create_alert(db, message)
            except Exception as e:
                logger.error(
                    "告警落库失败",
                    alert_type=message.get("alert_type"),
                    prefix=message.get("prefix"),
                    error=str(e),
                    exc_info=True,
                )
                return

            # 推送到已配置的通知通道（webhook/syslog/kafka）
            try:
                event_data = {
                    "id": alert.id,
                    "alert_type": alert.alert_type,
                    "severity": alert.severity,
                    "prefix": alert.prefix,
                    "origin_as": alert.origin_as,
                    "title": alert.title,
                    "description": alert.description,
                    "risk_score": alert.risk_score,
                    "confidence": alert.confidence,
                    "first_seen_at": alert.first_seen_at.isoformat()
                    if alert.first_seen_at
                    else None,
                }
                await publish_event(
                    db,
                    event_type="alert.created",
                    event_data=event_data,
                    channels=_ALERT_CHANNELS,
                )
            except Exception as e:
                logger.warning(
                    "告警通知推送失败（不影响落库）",
                    alert_id=alert.id,
                    error=str(e),
                )

            # 触发 Playbook 自动响应：匹配处置规则生成 RemediationAction
            try:
                from app.services.playbook_engine import trigger_playbooks

                actions = await trigger_playbooks(db, alert)
                if actions:
                    logger.info(
                        "Playbook 自动响应已生成处置动作",
                        alert_id=alert.id,
                        actions=len(actions),
                    )
            except Exception as e:
                logger.warning(
                    "Playbook 触发失败（不影响告警落库）",
                    alert_id=alert.id,
                    error=str(e),
                )

            # 实时推送告警到前端（SSE via Redis pub/sub，2.0 阶段4）
            try:
                from app.services.realtime_publisher import publish_alert_event

                await publish_alert_event(
                    "alert.created",
                    {
                        "id": alert.id,
                        "alert_type": alert.alert_type,
                        "severity": alert.severity,
                        "prefix": alert.prefix,
                        "origin_as": alert.origin_as,
                        "title": alert.title,
                        "risk_score": alert.risk_score,
                    },
                )
            except Exception as e:
                logger.debug("实时推送失败（不影响告警）", error=str(e))

            logger.info(
                "告警已处理",
                alert_id=alert.id,
                alert_type=alert.alert_type,
                prefix=alert.prefix,
                severity=alert.severity,
            )

            # 记录 Prometheus 指标（2.0 阶段5）
            try:
                from app.core.metrics_registry import alerts_total

                alerts_total.labels(
                    alert_type=alert.alert_type, severity=alert.severity
                ).inc()
            except Exception:
                pass


__all__ = ["AlertConsumer"]
