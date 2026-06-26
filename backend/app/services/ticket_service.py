"""事件工单与 SLA 服务。

提供工单的创建、受理、状态流转、SLA 时限计算与超时升级扫描。

SLA 逻辑：
- 告警升级为事件后，按其最高严重等级查 ``sla_policies`` 得响应/解决时限
- ``response_due_at`` = 创建时间 + response_minutes
- ``resolution_due_at`` = 创建时间 + resolution_minutes
- ``sla_due_at`` = response_due_at（响应未认领则到期；认领后更新为 resolution_due_at）
- 调度器每分钟调用 :func:`scan_sla_breaches` 扫描超时工单，逐级升级
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession  # noqa: F401  (AsyncSession 用于类型注解)
from structlog.stdlib import BoundLogger

from app.core.logging import get_logger
from app.models.detection import Incident
from app.models.playbook import IncidentTicket, SLAPolicy

logger: BoundLogger = get_logger("app.ticket_service")

# 升级层级 → 下一层级的受理提示（实际升级通知由通知服务发送）
_ESCALATION_LEVELS = {0: "一线运维", 1: "二线专家", 2: "安全主管", 3: "管理层"}


async def get_sla_policy(db: AsyncSession, severity: str) -> SLAPolicy | None:
    """查询指定严重等级的 SLA 策略。"""
    stmt = select(SLAPolicy).where(SLAPolicy.severity == severity)
    result = await db.execute(stmt)
    return result.scalar_one_or_none()


async def create_ticket_for_incident(
    db: AsyncSession, incident: Incident
) -> IncidentTicket | None:
    """为事件创建工单并设置 SLA 时限。

    Args:
        db: 异步数据库会话
        incident: 事件对象

    Returns:
        创建的工单；若无对应 SLA 策略则返回 None
    """
    policy = await get_sla_policy(db, incident.severity)
    if policy is None:
        logger.warning("无 SLA 策略，跳过工单创建", incident_id=incident.id, severity=incident.severity)
        return None

    now = datetime.now(UTC)
    response_due = now + timedelta(minutes=policy.response_minutes)
    resolution_due = now + timedelta(minutes=policy.resolution_minutes)

    ticket = IncidentTicket(
        incident_id=incident.id,
        ticket_no=_generate_ticket_no(),
        title=incident.title,
        status="open",
        priority=_severity_to_priority(incident.severity),
        response_due_at=response_due,
        resolution_due_at=resolution_due,
        sla_due_at=response_due,  # 初始 SLA 到期 = 响应到期
        escalation_level=0,
        tenant_id=getattr(incident, "tenant_id", None),
    )
    db.add(ticket)
    await db.flush()
    logger.info(
        "工单已创建",
        ticket_id=ticket.id,
        ticket_no=ticket.ticket_no,
        incident_id=incident.id,
        response_due=response_due.isoformat(),
        resolution_due=resolution_due.isoformat(),
    )
    return ticket


async def assign_ticket(
    db: AsyncSession, ticket_id: int, assignee: int
) -> IncidentTicket | None:
    """受理工单（认领），更新响应时间与 SLA 到期。"""
    stmt = select(IncidentTicket).where(IncidentTicket.id == ticket_id)
    result = await db.execute(stmt)
    ticket = result.scalar_one_or_none()
    if ticket is None:
        return None

    now = datetime.now(UTC)
    ticket.assignee = assignee
    ticket.status = "assigned"
    ticket.first_responded_at = now
    # 认领后 SLA 到期更新为解决到期
    if ticket.resolution_due_at:
        ticket.sla_due_at = ticket.resolution_due_at
    await db.flush()
    logger.info("工单已受理", ticket_id=ticket_id, assignee=assignee)
    return ticket


async def update_ticket_status(
    db: AsyncSession, ticket_id: int, status: str, notes: str | None = None
) -> IncidentTicket | None:
    """更新工单状态。resolved/closed 时记录解决时间。"""
    stmt = select(IncidentTicket).where(IncidentTicket.id == ticket_id)
    result = await db.execute(stmt)
    ticket = result.scalar_one_or_none()
    if ticket is None:
        return None

    ticket.status = status
    if notes:
        ticket.notes = notes
    if status in ("resolved", "closed") and ticket.resolved_at is None:
        ticket.resolved_at = datetime.now(UTC)
    await db.flush()
    return ticket


async def scan_sla_breaches(db: AsyncSession) -> dict[str, int]:
    """扫描超时工单并逐级升级（由调度器每分钟调用）。

    Returns:
        统计字典：``{"checked": N, "escalated": M}``
    """
    now = datetime.now(UTC)
    # 查询未关闭且 SLA 已到期的工单
    stmt = select(IncidentTicket).where(
        IncidentTicket.sla_due_at.is_not(None),
        IncidentTicket.sla_due_at < now,
        IncidentTicket.status.notin_(["resolved", "closed"]),
    )
    result = await db.execute(stmt)
    tickets = list(result.scalars().all())

    escalated = 0
    for ticket in tickets:
        new_level = min(ticket.escalation_level + 1, max(_ESCALATION_LEVELS))
        if new_level == ticket.escalation_level:
            continue  # 已到最高级
        ticket.escalation_level = new_level
        ticket.status = "escalated"
        # 升级后 SLA 到期延长一个响应周期（给下一层级处置时间）
        policy = await get_sla_policy(db, _priority_to_severity(ticket.priority))
        if policy:
            ticket.sla_due_at = now + timedelta(minutes=policy.response_minutes)
        escalated += 1
        logger.warning(
            "工单 SLA 超时升级",
            ticket_id=ticket.id,
            ticket_no=ticket.ticket_no,
            new_level=new_level,
            handler=_ESCALATION_LEVELS[new_level],
        )

    if escalated:
        await db.flush()
        await db.commit()

    return {"checked": len(tickets), "escalated": escalated}


async def get_ticket(db: AsyncSession, ticket_id: int) -> IncidentTicket | None:
    """查询工单。"""
    stmt = select(IncidentTicket).where(IncidentTicket.id == ticket_id)
    result = await db.execute(stmt)
    return result.scalar_one_or_none()


async def list_tickets(
    db: AsyncSession,
    status: str | None = None,
    incident_id: int | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[IncidentTicket]:
    """查询工单列表。"""
    stmt = select(IncidentTicket)
    if status is not None:
        stmt = stmt.where(IncidentTicket.status == status)
    if incident_id is not None:
        stmt = stmt.where(IncidentTicket.incident_id == incident_id)
    stmt = stmt.order_by(IncidentTicket.sla_due_at.asc().nulls_last()).limit(limit).offset(offset)
    result = await db.execute(stmt)
    return list(result.scalars().all())


async def get_ticket_stats(db: AsyncSession) -> dict[str, int]:
    """工单统计（按状态）。"""
    from sqlalchemy import func

    stmt = (
        select(IncidentTicket.status, func.count(IncidentTicket.id))
        .group_by(IncidentTicket.status)
    )
    result = await db.execute(stmt)
    return dict(result.all())


def _generate_ticket_no() -> str:
    """生成工单编号：T-YYYYMMDD-8位随机。"""
    now = datetime.now(UTC)
    return f"T-{now.strftime('%Y%m%d')}-{uuid.uuid4().hex[:8].upper()}"


def _severity_to_priority(severity: str) -> str:
    mapping = {"P0": "immediate", "P1": "high", "P2": "medium", "P3": "low", "P4": "low"}
    return mapping.get(severity, "medium")


def _priority_to_severity(priority: str) -> str:
    mapping = {"immediate": "P0", "high": "P1", "medium": "P2", "low": "P3"}
    return mapping.get(priority, "P3")


__all__ = [
    "assign_ticket",
    "create_ticket_for_incident",
    "get_sla_policy",
    "get_ticket",
    "get_ticket_stats",
    "list_tickets",
    "scan_sla_breaches",
    "update_ticket_status",
]
