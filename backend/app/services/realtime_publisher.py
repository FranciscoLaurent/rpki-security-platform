"""实时事件发布（Redis pub/sub）。

事件发布方（alert_consumer、event_publisher）调用 :func:`publish_realtime`
将事件 PUBLISH 到 Redis 频道；SSE 端点 :mod:`streams` 订阅频道推送到前端。

频道设计：
- ``realtime:alerts`` 告警事件（新建/状态变更）
- ``realtime:bgp`` BGP 事件（实时公告/撤路）
- ``realtime:system`` 系统事件（同步状态/健康）

Redis 不可用时降级为静默跳过（不影响主链路落库）。
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from structlog.stdlib import BoundLogger

from app.core.logging import get_logger
from app.core.redis import get_redis_client

logger: BoundLogger = get_logger("app.realtime")

# 频道常量
CHANNEL_ALERTS = "realtime:alerts"
CHANNEL_BGP = "realtime:bgp"
CHANNEL_SYSTEM = "realtime:system"


async def publish_realtime(channel: str, event_type: str, data: dict[str, Any]) -> None:
    """发布实时事件到 Redis 频道。

    Args:
        channel: 频道名（CHANNEL_ALERTS/BGP/SYSTEM）
        event_type: 事件类型（如 alert.created）
        data: 事件数据
    """
    payload = {
        "event_type": event_type,
        "timestamp": datetime.now(UTC).isoformat(),
        "data": data,
    }
    try:
        client = get_redis_client()
        await client.publish(channel, json.dumps(payload, ensure_ascii=False, default=str))
    except RuntimeError:
        # Redis 未初始化，静默跳过
        pass
    except Exception as e:
        logger.debug("实时事件发布失败（不影响主链路）", channel=channel, error=str(e))


async def publish_alert_event(event_type: str, data: dict[str, Any]) -> None:
    """发布告警实时事件。"""
    await publish_realtime(CHANNEL_ALERTS, event_type, data)


async def publish_bgp_event(event_type: str, data: dict[str, Any]) -> None:
    """发布 BGP 实时事件。"""
    await publish_realtime(CHANNEL_BGP, event_type, data)


async def publish_system_event(event_type: str, data: dict[str, Any]) -> None:
    """发布系统实时事件。"""
    await publish_realtime(CHANNEL_SYSTEM, event_type, data)


__all__ = [
    "CHANNEL_ALERTS",
    "CHANNEL_BGP",
    "CHANNEL_SYSTEM",
    "publish_alert_event",
    "publish_bgp_event",
    "publish_realtime",
    "publish_system_event",
]
