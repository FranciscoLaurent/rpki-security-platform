"""创建 Playbook、工单与 SLA 数据表

Revision ID: 0011
Revises: 0010
Create Date: 2026-06-26 00:00:00

创建以下数据表（2.0 阶段1 告警处置闭环）：
- playbooks：告警处置 Playbook（告警类型/严重度 → 自动处置动作）
- sla_policies：按严重等级的 SLA 响应/解决时限
- incident_tickets：事件工单（关联事件、受理人、SLA 到期、升级层级）
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

# 迁移版本号
revision: str = "0011"
down_revision: str | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # playbooks
    op.create_table(
        "playbooks",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(200), nullable=False, comment="Playbook 名称"),
        sa.Column("description", sa.Text(), nullable=True, comment="描述"),
        sa.Column(
            "alert_type", sa.String(50), nullable=True, comment="匹配的告警类型，空表示全部"
        ),
        sa.Column(
            "severity", sa.String(10), nullable=True, comment="匹配的严重等级，空表示全部"
        ),
        sa.Column(
            "actions", sa.JSON(), nullable=False, comment="自动处置动作列表"
        ),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("1"), comment="是否启用"),
        sa.Column(
            "require_approval",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("1"),
            comment="高危动作是否需人工审批（默认是）",
        ),
        sa.Column("tenant_id", sa.Integer(), nullable=True, comment="租户 ID"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_playbooks_alert_type", "playbooks", ["alert_type"])
    op.create_index("ix_playbooks_severity", "playbooks", ["severity"])
    op.create_index("ix_playbooks_enabled", "playbooks", ["enabled"])

    # sla_policies
    op.create_table(
        "sla_policies",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("severity", sa.String(10), nullable=False, comment="严重等级 P0-P4"),
        sa.Column("response_minutes", sa.Integer(), nullable=False, comment="响应时限（分钟）"),
        sa.Column("resolution_minutes", sa.Integer(), nullable=False, comment="解决时限（分钟）"),
        sa.Column("description", sa.Text(), nullable=True, comment="描述"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("severity", name="uq_sla_policies_severity"),
    )

    # incident_tickets
    op.create_table(
        "incident_tickets",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("incident_id", sa.Integer(), nullable=False, comment="关联事件 ID"),
        sa.Column("ticket_no", sa.String(64), nullable=False, comment="工单编号"),
        sa.Column("title", sa.String(500), nullable=False, comment="工单标题"),
        sa.Column("assignee", sa.Integer(), nullable=True, comment="受理人用户 ID"),
        sa.Column(
            "status",
            sa.String(20),
            nullable=False,
            server_default="open",
            comment="状态：open/assigned/in_progress/resolved/closed/escalated",
        ),
        sa.Column(
            "priority", sa.String(20), nullable=False, server_default="medium", comment="优先级"
        ),
        sa.Column("response_due_at", sa.DateTime(timezone=True), nullable=True, comment="响应到期时间"),
        sa.Column("resolution_due_at", sa.DateTime(timezone=True), nullable=True, comment="解决到期时间"),
        sa.Column("sla_due_at", sa.DateTime(timezone=True), nullable=True, comment="SLA 综合到期时间"),
        sa.Column("first_responded_at", sa.DateTime(timezone=True), nullable=True, comment="首次响应时间"),
        sa.Column("resolved_at", sa.DateTime(timezone=True), nullable=True, comment="解决时间"),
        sa.Column(
            "escalation_level",
            sa.Integer(),
            nullable=False,
            server_default="0",
            comment="升级层级（0=未升级）",
        ),
        sa.Column("notes", sa.Text(), nullable=True, comment="处置备注"),
        sa.Column("tenant_id", sa.Integer(), nullable=True, comment="租户 ID"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("ticket_no", name="uq_incident_tickets_ticket_no"),
        sa.ForeignKeyConstraint(["incident_id"], ["incidents.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_incident_tickets_incident_id", "incident_tickets", ["incident_id"])
    op.create_index("ix_incident_tickets_status", "incident_tickets", ["status"])
    op.create_index("ix_incident_tickets_sla_due_at", "incident_tickets", ["sla_due_at"])

    # 默认 SLA 策略
    op.bulk_insert(
        sa.table(
            "sla_policies",
            sa.column("severity", sa.String),
            sa.column("response_minutes", sa.Integer),
            sa.column("resolution_minutes", sa.Integer),
            sa.column("description", sa.Text),
        ),
        [
            {"severity": "P0", "response_minutes": 5, "resolution_minutes": 60, "description": "紧急：5分钟响应、1小时解决"},
            {"severity": "P1", "response_minutes": 15, "resolution_minutes": 240, "description": "高危：15分钟响应、4小时解决"},
            {"severity": "P2", "response_minutes": 60, "resolution_minutes": 720, "description": "中危：1小时响应、12小时解决"},
            {"severity": "P3", "response_minutes": 240, "resolution_minutes": 2880, "description": "低危：4小时响应、2天解决"},
            {"severity": "P4", "response_minutes": 480, "resolution_minutes": 5760, "description": "提示：8小时响应、4天解决"},
        ],
    )


def downgrade() -> None:
    op.drop_index("ix_incident_tickets_sla_due_at", table_name="incident_tickets")
    op.drop_index("ix_incident_tickets_status", table_name="incident_tickets")
    op.drop_index("ix_incident_tickets_incident_id", table_name="incident_tickets")
    op.drop_table("incident_tickets")
    op.drop_table("sla_policies")
    op.drop_index("ix_playbooks_enabled", table_name="playbooks")
    op.drop_index("ix_playbooks_severity", table_name="playbooks")
    op.drop_index("ix_playbooks_alert_type", table_name="playbooks")
    op.drop_table("playbooks")
