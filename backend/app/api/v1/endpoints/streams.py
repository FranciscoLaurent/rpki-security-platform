"""实时事件流 SSE 端点。

通过 Server-Sent Events 向前端推送实时告警/BGP/系统事件。后端订阅 Redis
pub/sub 频道，跨副本广播（任一副本发布的事件，所有副本的 SSE 连接都能收到）。

前端用 EventSource 连接 ``/api/v1/streams/alerts``，断线自动重连。
"""

from __future__ import annotations

import asyncio
import json
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession
from sse_starlette.sse import EventSourceResponse

from app.api.deps import get_current_user, get_db, oauth2_scheme
from app.core.logging import get_logger
from app.core.redis import get_redis_client
from app.models.user import User
from app.services.realtime_publisher import CHANNEL_ALERTS, CHANNEL_BGP, CHANNEL_SYSTEM

logger = get_logger("app.streams")

router = APIRouter()

# 频道映射
_CHANNELS = {
    "alerts": CHANNEL_ALERTS,
    "bgp": CHANNEL_BGP,
    "system": CHANNEL_SYSTEM,
    "all": None,  # 订阅全部
}


async def _event_generator(
    channels: list[str], stop_event: asyncio.Event
):
    """SSE 事件生成器：订阅 Redis 频道并 yield 事件。

    Redis pub/sub 在线程池中执行（redis-py async 的 get_message 是协程）。
    """
    try:
        client = get_redis_client()
    except RuntimeError:
        # Redis 不可用，发送降级提示后关闭
        yield {"event": "error", "data": json.dumps({"message": "实时服务不可用（Redis 未连接）"})}
        return

    pubsub = client.pubsub()
    # 订阅指定频道或全部
    target_channels = (
        list({CHANNEL_ALERTS, CHANNEL_BGP, CHANNEL_SYSTEM})
        if "all" in channels
        else [_CHANNELS[c] for c in channels if c in _CHANNELS and _CHANNELS[c]]
    )
    if not target_channels:
        target_channels = [CHANNEL_ALERTS]

    await pubsub.subscribe(*target_channels)
    logger.info("SSE 订阅建立", channels=target_channels)

    try:
        while not stop_event.is_set():
            message: dict[str, Any] = await pubsub.get_message(
                ignore_subscribe_messages=True, timeout=1.0
            )
            if message is None:
                # 心跳，保持连接
                yield {"event": "ping", "data": ""}
                continue
            if message.get("type") == "message":
                channel = message.get("channel", b"").decode() if isinstance(message.get("channel"), bytes) else str(message.get("channel", ""))
                data = message.get("data", b"")
                if isinstance(data, bytes):
                    data = data.decode()
                # event 名用频道名简化前端处理
                event_name = channel.split(":")[-1] if ":" in channel else channel
                yield {"event": event_name, "data": data}
    except asyncio.CancelledError:
        logger.info("SSE 连接取消")
        raise
    finally:
        await pubsub.unsubscribe(*target_channels)
        await pubsub.close()
        logger.info("SSE 订阅关闭", channels=target_channels)


async def _resolve_stream_user(
    header_token: str | None = Depends(oauth2_scheme),
    query_token: str | None = Query(
        None, description="SSE 访问令牌（浏览器原生 EventSource 无法设置 Authorization 头时使用）"
    ),
    db: AsyncSession = Depends(get_db),
) -> User:
    """SSE 专用认证：优先 Authorization 头，其次 token 查询参数。

    浏览器原生 EventSource 无法携带自定义请求头，故额外支持 ``?token=`` 查询参数
    传递 JWT，其余逻辑复用 ``get_current_user``。对原有 Header 认证完全兼容。
    """
    token = header_token or query_token
    user = await get_current_user(token=token, db=db)
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="用户未激活"
        )
    return user


@router.get("/{stream_type}")
async def stream_events(
    stream_type: str,
    user: User = Depends(_resolve_stream_user),
):
    """SSE 事件流。

    Args:
        stream_type: 流类型 alerts/bgp/system/all
    """
    if stream_type not in _CHANNELS:
        stream_type = "all"
    channels = [stream_type]
    stop_event = asyncio.Event()

    return EventSourceResponse(_event_generator(channels, stop_event))


@router.get("/")
async def stream_all(
    channels: str = Query("alerts", description="逗号分隔的频道：alerts,bgp,system,all"),
    user: User = Depends(_resolve_stream_user),
):
    """订阅多个频道的 SSE 流（默认 alerts）。"""
    channel_list = [c.strip() for c in channels.split(",") if c.strip()]
    if not channel_list or "all" in channel_list:
        channel_list = ["all"]
    stop_event = asyncio.Event()
    return EventSourceResponse(_event_generator(channel_list, stop_event))
