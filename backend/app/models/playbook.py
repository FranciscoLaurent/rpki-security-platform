"""告警处置 Playbook 与 SLA 数据模型。

Playbook 描述"某类告警触发时自动执行哪些处置动作"的规则，动作以 Python
函数式注册（见 :mod:`app.services.playbook_engine`），落库时仅存动作名与
参数，执行时由引擎查找对应函数。SLA 策略按严重等级定义响应/解决时限，
超时由调度器扫描升级。
"""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TenantMixin, TimestampMixin


class Playbook(Base, TimestampMixin, TenantMixin):
    """Playbook 模型：告警类型/严重度 → 自动处置动作集合。"""

    __tablename__ = "playbooks"
    __table_args__ = (
        Index("ix_playbooks_alert_type", "alert_type"),
        Index("ix_playbooks_severity", "severity"),
        Index("ix_playbooks_enabled", "enabled"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False, comment="Playbook 名称")
    description: Mapped[str | None] = mapped_column(Text, nullable=True, comment="描述")
    # 触发条件：alert_type 与 severity（可空表示通配）
    alert_type: Mapped[str | None] = mapped_column(
        String(50), nullable=True, comment="匹配的告警类型，空表示全部"
    )
    severity: Mapped[str | None] = mapped_column(
        String(10), nullable=True, comment="匹配的严重等级，空表示全部"
    )
    # 动作列表：JSON 数组，每项 {"action": "contact_asn", "params": {...}, "dry_run": bool}
    actions: Mapped[list[dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list, comment="自动处置动作列表"
    )
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, comment="是否启用"
    )
    # 高危动作（fix_roa/announce_legitimate_prefix）默认需人工审批
    require_approval: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=True,
        comment="高危动作是否需人工审批（默认是）",
    )

    def __repr__(self) -> str:
        return f"<Playbook(id={self.id}, name={self.name}, alert_type={self.alert_type})>"


class SLAPolicy(Base, TimestampMixin):
    """SLA 策略：按严重等级定义响应/解决时限（分钟）。"""

    __tablename__ = "sla_policies"
    __table_args__ = (Index("ix_sla_policies_severity", "severity", unique=True),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    severity: Mapped[str] = mapped_column(
        String(10), nullable=False, unique=True, comment="严重等级 P0-P4"
    )
    response_minutes: Mapped[int] = mapped_column(
        Integer, nullable=False, comment="响应时限（分钟，从告警到认领）"
    )
    resolution_minutes: Mapped[int] = mapped_column(
        Integer, nullable=False, comment="解决时限（分钟，从告警到关闭）"
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True, comment="描述")

    def __repr__(self) -> str:
        return f"<SLAPolicy(severity={self.severity}, response={self.response_minutes}m)>"


class IncidentTicket(Base, TimestampMixin, TenantMixin):
    """事件工单：关联事件，记录受理人、SLA 到期时间与状态。"""

    __tablename__ = "incident_tickets"
    __table_args__ = (
        Index("ix_incident_tickets_incident_id", "incident_id"),
        Index("ix_incident_tickets_status", "status"),
        Index("ix_incident_tickets_sla_due_at", "sla_due_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    incident_id: Mapped[int] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False,
        comment="关联事件 ID",
    )
    ticket_no: Mapped[str] = mapped_column(
        String(64), nullable=False, unique=True, comment="工单编号"
    )
    title: Mapped[str] = mapped_column(String(500), nullable=False, comment="工单标题")
    assignee: Mapped[int | None] = mapped_column(
        Integer, nullable=True, comment="受理人用户 ID"
    )
    status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="open",
        comment="状态：open/assigned/in_progress/resolved/closed/escalated",
    )
    priority: Mapped[str] = mapped_column(
        String(20), nullable=False, default="medium", comment="优先级"
    )
    # SLA 时间点
    response_due_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, comment="响应到期时间"
    )
    resolution_due_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, comment="解决到期时间"
    )
    sla_due_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, comment="SLA 综合到期时间（用于超时扫描）"
    )
    first_responded_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, comment="首次响应时间"
    )
    resolved_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, comment="解决时间"
    )
    escalation_level: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, comment="升级层级（0=未升级）"
    )
    notes: Mapped[str | None] = mapped_column(Text, nullable=True, comment="处置备注")

    def __repr__(self) -> str:
        return f"<IncidentTicket(id={self.id}, ticket_no={self.ticket_no}, status={self.status})>"
