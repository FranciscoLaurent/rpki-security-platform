"""Playbook 与 SLA 相关 Pydantic 模式。

注意：本模块不通过 ``app.schemas.__init__`` 注册，使用方需显式导入。
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

# ──────────────────────────────────────────────
# Playbook
# ──────────────────────────────────────────────


class PlaybookActionSpec(BaseModel):
    """Playbook 中的单个处置动作规格。"""

    action: str = Field(..., description="动作名（如 contact_asn/fix_roa）")
    params: dict[str, Any] = Field(default_factory=dict, description="动作参数")
    dry_run: bool = Field(False, description="是否试运行（仅记录不执行）")


class PlaybookBase(BaseModel):
    """Playbook 基础字段。"""

    name: str = Field(..., max_length=200, description="Playbook 名称")
    description: str | None = Field(None, description="描述")
    alert_type: str | None = Field(None, max_length=50, description="匹配的告警类型，空表示全部")
    severity: str | None = Field(None, max_length=10, description="匹配的严重等级，空表示全部")
    actions: list[PlaybookActionSpec] = Field(default_factory=list, description="自动处置动作列表")
    enabled: bool = Field(True, description="是否启用")
    require_approval: bool = Field(True, description="高危动作是否需人工审批")


class PlaybookCreate(PlaybookBase):
    """创建 Playbook 请求。"""


class PlaybookUpdate(BaseModel):
    """更新 Playbook 请求（所有字段可选）。"""

    name: str | None = Field(None, max_length=200)
    description: str | None = None
    alert_type: str | None = Field(None, max_length=50)
    severity: str | None = Field(None, max_length=10)
    actions: list[PlaybookActionSpec] | None = None
    enabled: bool | None = None
    require_approval: bool | None = None


class PlaybookResponse(PlaybookBase):
    """Playbook 响应。"""

    model_config = ConfigDict(from_attributes=True)

    id: int
    tenant_id: int | None = None
    created_at: datetime
    updated_at: datetime


# ──────────────────────────────────────────────
# SLA 策略
# ──────────────────────────────────────────────


class SLAPolicyBase(BaseModel):
    """SLA 策略基础字段。"""

    severity: str = Field(..., max_length=10, description="严重等级 P0-P4")
    response_minutes: int = Field(..., ge=1, description="响应时限（分钟）")
    resolution_minutes: int = Field(..., ge=1, description="解决时限（分钟）")
    description: str | None = None


class SLAPolicyCreate(SLAPolicyBase):
    """创建 SLA 策略。"""


class SLAPolicyUpdate(BaseModel):
    """更新 SLA 策略。"""

    response_minutes: int | None = Field(None, ge=1)
    resolution_minutes: int | None = Field(None, ge=1)
    description: str | None = None


class SLAPolicyResponse(SLAPolicyBase):
    """SLA 策略响应。"""

    model_config = ConfigDict(from_attributes=True)

    id: int
    created_at: datetime
    updated_at: datetime


# ──────────────────────────────────────────────
# 处置动作
# ──────────────────────────────────────────────


class RemediationActionResponse(BaseModel):
    """处置动作响应。"""

    model_config = ConfigDict(from_attributes=True)

    id: int
    incident_id: int | None = None
    action_type: str
    title: str
    description: str | None = None
    target: str | None = None
    priority: str
    status: str
    executed_by: int | None = None
    executed_at: datetime | None = None
    result: str | None = None
    result_details: dict[str, Any] | None = None
    is_auto_generated: bool
    created_at: datetime
    updated_at: datetime
