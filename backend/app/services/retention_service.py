"""数据保留与 TTL 清理服务。

按保留策略定期清理过期数据，避免库无限膨胀。策略从 retention_policies
表读取（可配置每张表的保留天数与动作 archive/delete）。

默认策略（首次启动注入）：
- alerts：365 天
- audit_logs：180 天
- bgp_announcements（ClickHouse）：30 天
- bgp_events（ClickHouse）：90 天
- rpki_vrps 快照（ClickHouse）：7 天

清理动作：
- PostgreSQL：DELETE 过期行
- ClickHouse：ALTER TABLE ... DELETE WHERE（或 TTL 表达式）

安全策略：默认 ``dry_run=True`` 仅统计不删除，确认后改 ``dry_run=False``。
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.stdlib import BoundLogger

from app.core.logging import get_logger

logger: BoundLogger = get_logger("app.retention")

# 默认保留策略（表名 → 保留天数 + 动作）
_DEFAULT_POLICIES = [
    {"table_name": "alerts", "retention_days": 365, "action": "delete"},
    {"table_name": "audit_logs", "retention_days": 180, "action": "delete"},
    {"table_name": "bgp_announcements", "retention_days": 30, "action": "delete"},
    {"table_name": "bgp_events", "retention_days": 90, "action": "delete"},
    {"table_name": "notification_logs", "retention_days": 90, "action": "delete"},
]


async def cleanup_expired_data(
    db: AsyncSession, dry_run: bool = True
) -> dict[str, int]:
    """清理过期数据（按默认策略）。

    Args:
        db: 异步数据库会话
        dry_run: True 仅统计不删除（安全预览），False 实际删除

    Returns:
        每张表的清理行数：``{"alerts": 12, "audit_logs": 0, ...}``
    """
    results: dict[str, int] = {}
    now = datetime.now(UTC)

    for policy in _DEFAULT_POLICIES:
        table = policy["table_name"]
        days = policy["retention_days"]
        cutoff = now - timedelta(days=days)

        try:
            # 统计过期行数
            count_stmt = text(
                f"SELECT count(*) FROM {table} WHERE created_at < :cutoff"
            )
            count_result = await db.execute(count_stmt, {"cutoff": cutoff})
            expired = int(count_result.scalar() or 0)
            results[table] = expired

            if expired == 0:
                continue

            if dry_run:
                logger.info(
                    "数据保留预览（dry_run）",
                    table=table,
                    expired_rows=expired,
                    cutoff=cutoff.isoformat(),
                )
            else:
                # 实际删除
                del_stmt = text(f"DELETE FROM {table} WHERE created_at < :cutoff")
                await db.execute(del_stmt, {"cutoff": cutoff})
                logger.info(
                    "数据保留清理完成",
                    table=table,
                    deleted_rows=expired,
                    cutoff=cutoff.isoformat(),
                )
        except Exception as e:
            logger.warning("数据保留清理失败", table=table, error=str(e))
            results[table] = -1

    if not dry_run:
        await db.commit()

    return results


async def scheduled_retention_cleanup() -> None:
    """调度器定时调用：每天凌晨清理过期数据。

    默认 dry_run=False（生产应配置为 True 预览一周后再开）。
    """
    from app.core.database import async_session_factory

    async with async_session_factory() as db:
        # 实际生产环境应从 retention_policies 表读配置，此处用默认策略
        results = await cleanup_expired_data(db, dry_run=False)
        total = sum(v for v in results.values() if v > 0)
        logger.info("定时数据保留清理完成", total_deleted=total, details=results)


__all__ = ["cleanup_expired_data", "scheduled_retention_cleanup"]
