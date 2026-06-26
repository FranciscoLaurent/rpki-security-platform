"""事件工单 API 端点。

提供工单查询、受理、状态流转与统计接口，以及处置动作的人工执行。

注意：本端点模块需在路由聚合处显式 ``include_router``。
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_permissions
from app.core.database import get_db
from app.models.forensics import RemediationAction
from app.models.user import User
from app.schemas.playbook import RemediationActionResponse
from app.schemas.ticket import (
    TicketAssign,
    TicketListResponse,
    TicketResponse,
    TicketStatsResponse,
    TicketStatusUpdate,
)
from app.services.playbook_engine import execute_remediation
from app.services.ticket_service import (
    assign_ticket,
    get_ticket,
    get_ticket_stats,
    list_tickets,
    scan_sla_breaches,
    update_ticket_status,
)

router = APIRouter()

TICKET_READ = "ticket:read"
TICKET_WRITE = "ticket:write"


@router.get("", response_model=TicketListResponse)
async def list_tickets_endpoint(
    status_filter: str | None = Query(None, alias="status", description="按状态过滤"),
    incident_id: int | None = Query(None, description="按事件 ID 过滤"),
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(TICKET_READ)),
) -> TicketListResponse:
    """查询工单列表。"""
    tickets = await list_tickets(db, status=status_filter, incident_id=incident_id, limit=limit, offset=offset)
    return TicketListResponse(items=tickets, total=len(tickets))


@router.get("/stats", response_model=TicketStatsResponse)
async def get_ticket_stats_endpoint(
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(TICKET_READ)),
) -> TicketStatsResponse:
    """工单统计与 SLA 超时扫描结果。"""
    by_status = await get_ticket_stats(db)
    # 顺便触发一次 SLA 超时扫描
    sla_scan = await scan_sla_breaches(db)
    return TicketStatsResponse(by_status=by_status, sla_breach_scan=sla_scan)


@router.get("/{ticket_id}", response_model=TicketResponse)
async def get_ticket_endpoint(
    ticket_id: int,
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(TICKET_READ)),
) -> object:
    """查询单个工单。"""
    ticket = await get_ticket(db, ticket_id)
    if ticket is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"工单 {ticket_id} 不存在")
    return ticket


@router.post("/{ticket_id}/assign", response_model=TicketResponse)
async def assign_ticket_endpoint(
    ticket_id: int,
    payload: TicketAssign,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permissions(TICKET_WRITE)),
) -> object:
    """受理工单（认领）。"""
    ticket = await assign_ticket(db, ticket_id, payload.assignee)
    if ticket is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"工单 {ticket_id} 不存在")
    return ticket


@router.patch("/{ticket_id}/status", response_model=TicketResponse)
async def update_ticket_status_endpoint(
    ticket_id: int,
    payload: TicketStatusUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permissions(TICKET_WRITE)),
) -> object:
    """更新工单状态。"""
    ticket = await update_ticket_status(db, ticket_id, payload.status, payload.notes)
    if ticket is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"工单 {ticket_id} 不存在")
    return ticket


# ──────────────────────────────────────────────
# 处置动作人工执行
# ──────────────────────────────────────────────


@router.post(
    "/remediations/{remediation_id}/execute",
    response_model=RemediationActionResponse,
)
async def execute_remediation_endpoint(
    remediation_id: int,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_permissions(TICKET_WRITE)),
) -> RemediationAction:
    """人工审批后执行一条 pending 的处置动作。

    高危动作（fix_roa 等）由 Playbook 生成 pending 记录，经人工审批后调用此接口执行。
    """
    stmt = select(RemediationAction).where(RemediationAction.id == remediation_id)
    result = await db.execute(stmt)
    remediation = result.scalar_one_or_none()
    if remediation is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"处置动作 {remediation_id} 不存在")
    if remediation.status not in ("pending", "failed"):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            f"处置动作状态为 {remediation.status}，不可执行（仅 pending/failed 可执行）",
        )

    remediation.executed_by = current_user.id
    executed = await execute_remediation(db, remediation)
    await db.commit()
    await db.refresh(executed)
    return executed
