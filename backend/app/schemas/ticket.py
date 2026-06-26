"""事件工单 Pydantic 模式。

注意：本模块不通过 ``app.schemas.__init__`` 注册，使用方需显式导入。
"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class TicketAssign(BaseModel):
    """工单受理请求。"""

    assignee: int = Field(..., description="受理人用户 ID")


class TicketStatusUpdate(BaseModel):
    """工单状态更新请求。"""

    status: str = Field(..., description="新状态：assigned/in_progress/resolved/closed")
    notes: str | None = Field(None, description="处置备注")


class TicketResponse(BaseModel):
    """工单响应。"""

    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int
    ticket_no: str
    title: str
    assignee: int | None = None
    status: str
    priority: str
    response_due_at: datetime | None = None
    resolution_due_at: datetime | None = None
    sla_due_at: datetime | None = None
    first_responded_at: datetime | None = None
    resolved_at: datetime | None = None
    escalation_level: int
    notes: str | None = None
    tenant_id: int | None = None
    created_at: datetime
    updated_at: datetime


class TicketListResponse(BaseModel):
    """工单列表响应。"""

    items: list[TicketResponse]
    total: int


class TicketStatsResponse(BaseModel):
    """工单统计响应。"""

    by_status: dict[str, int]
    sla_breach_scan: dict[str, int] | None = None
