"""创建 CA 连接表并扩展 ROA 变更请求

Revision ID: 0012
Revises: 0011
Create Date: 2026-06-26 00:00:00

2.0 阶段2 ROA 下发 CA 集成：
- ca_connections：RPKI CA 连接（Krill 等）
- roa_change_requests 加 ca_connection_id、ca_resource_id 字段
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0012"
down_revision: str | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # ca_connections
    op.create_table(
        "ca_connections",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(200), nullable=False, comment="连接名称"),
        sa.Column(
            "ca_type", sa.String(50), nullable=False, server_default="krill", comment="CA 类型"
        ),
        sa.Column("base_url", sa.String(512), nullable=False, comment="CA API 基础 URL"),
        sa.Column("ca_handle", sa.String(200), nullable=True, comment="CA 句柄（Krill CA 名）"),
        sa.Column("token_encrypted", sa.Text(), nullable=False, comment="加密的 API token"),
        sa.Column("parent_ca", sa.String(200), nullable=True, comment="父 CA"),
        sa.Column("parent_rrdp", sa.String(512), nullable=True, comment="父 CA RRDP URI"),
        sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.text("1"), comment="是否启用"),
        sa.Column("description", sa.Text(), nullable=True, comment="描述"),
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
    op.create_index("ix_ca_connections_name", "ca_connections", ["name"])
    op.create_index("ix_ca_connections_enabled", "ca_connections", ["enabled"])

    # roa_change_requests 加 CA 关联字段
    op.add_column(
        "roa_change_requests",
        sa.Column("ca_connection_id", sa.Integer(), nullable=True, comment="CA 连接 ID"),
    )
    op.add_column(
        "roa_change_requests",
        sa.Column("ca_resource_id", sa.String(255), nullable=True, comment="CA 侧资源 ID"),
    )
    op.create_index(
        "ix_roa_change_requests_ca_connection_id",
        "roa_change_requests",
        ["ca_connection_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_roa_change_requests_ca_connection_id", table_name="roa_change_requests"
    )
    op.drop_column("roa_change_requests", "ca_resource_id")
    op.drop_column("roa_change_requests", "ca_connection_id")
    op.drop_index("ix_ca_connections_enabled", table_name="ca_connections")
    op.drop_index("ix_ca_connections_name", table_name="ca_connections")
    op.drop_table("ca_connections")
