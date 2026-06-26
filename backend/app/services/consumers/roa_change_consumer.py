"""ROA 变更消费者。

消费 ``rpki-events`` topic 中与 ROA/VRP 变更相关的事件，触发 VRP 重建
并将新 VRP 推送到所有运行中的 RTR 服务引擎，保证 RTR 客户端及时拿到
最新的 VRP 数据。

数据流：ROA 变更执行 → rpki-events topic → 本消费者 →
vrp_service.generate_vrps（重建 VRP 表）→ rtr_service.update_vrps
（刷新每个运行中 RTR 引擎）。
"""

from __future__ import annotations

from typing import Any

from sqlalchemy import select

from app.core.database import async_session_factory
from app.core.kafka import Topics
from app.core.kafka_async import AsyncConsumer
from app.core.logging import get_logger
from app.models.rtr import RTRServer
from app.services.rtr_service import get_all_running_engines, update_vrps
from app.services.vrp_service import generate_vrps

logger = get_logger("app.consumers.roa_change")

# 触发 VRP 重建的事件类型
_REBUILD_EVENT_TYPES = {
    "roa.change.executed",
    "roa.change.rolled_back",
    "roa.created",
    "roa.updated",
    "roa.deleted",
    "vrp.rebuild",
    "rpki.sync.completed",
}


class ROAChangeConsumer(AsyncConsumer):
    """ROA 变更消费者：VRP 重建 + RTR 推送。"""

    def __init__(self) -> None:
        super().__init__(
            topic=Topics.RPKI_EVENTS,
            group_id="roa-change-processor",
        )

    async def process_message(self, message: dict[str, Any]) -> None:
        """处理 ROA/VRP 变更事件：重建 VRP 并刷新 RTR 引擎。

        Args:
            message: 事件，需含 ``event_type`` 字段
        """
        event_type = message.get("event_type")
        if event_type not in _REBUILD_EVENT_TYPES:
            return

        logger.info(
            "收到 ROA/VRP 变更事件，触发重建",
            event_type=event_type,
        )

        async with async_session_factory() as db:
            # 1. 重建 VRP 表（基于已验证 ROA）
            try:
                vrp_count = await generate_vrps(db)
                logger.info("VRP 重建完成", vrp_count=vrp_count)
            except Exception as e:
                logger.error(
                    "VRP 重建失败，跳过 RTR 推送",
                    error=str(e),
                    exc_info=True,
                )
                return

            # 2. 刷新所有运行中的 RTR 服务引擎
            running = get_all_running_engines()
            if not running:
                logger.debug("无运行中 RTR 引擎，跳过推送")
                return

            # 查询所有 RTR server 记录（含未运行），对运行中的调 update_vrps
            stmt = select(RTRServer)
            result = await db.execute(stmt)
            servers = list(result.scalars().all())

            pushed = 0
            for server in servers:
                if server.id not in running:
                    continue
                try:
                    await update_vrps(db, server.id)
                    pushed += 1
                except Exception as e:
                    logger.warning(
                        "RTR VRP 更新失败",
                        server_id=server.id,
                        error=str(e),
                    )

            logger.info(
                "RTR VRP 推送完成",
                pushed=pushed,
                total_running=len(running),
            )


__all__ = ["ROAChangeConsumer"]
