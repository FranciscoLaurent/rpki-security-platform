"""RPKI CA 集成数据模型。

CA 连接描述一个外部 RPKI CA（如 NLnetLabs Krill），ROA 变更执行时通过
对应 CA 的 API 真实下发 ROA，实现从"只读管理"到"闭环管控"。

token 字段使用 Fernet 加密存储（见 :mod:`app.core.field_encryption`）。
"""

from __future__ import annotations

from sqlalchemy import Boolean, Index, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, TenantMixin, TimestampMixin


class CAConnection(Base, TimestampMixin, TenantMixin):
    """RPKI CA 连接（如 Krill 实例）。"""

    __tablename__ = "ca_connections"
    __table_args__ = (
        Index("ix_ca_connections_name", "name"),
        Index("ix_ca_connections_enabled", "enabled"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False, comment="连接名称")
    ca_type: Mapped[str] = mapped_column(
        String(50), nullable=False, default="krill", comment="CA 类型：krill/magpie/other"
    )
    base_url: Mapped[str] = mapped_column(
        String(512), nullable=False, comment="CA API 基础 URL"
    )
    # Krill 的 CA 名（path 段 /api/v1/cas/{ca}/routes）
    ca_handle: Mapped[str | None] = mapped_column(
        String(200), nullable=True, comment="CA 句柄（Krill 的 CA 名）"
    )
    # Fernet 加密的 Bearer token
    token_encrypted: Mapped[str] = mapped_column(
        Text, nullable=False, comment="加密的 API token（Fernet）"
    )
    parent_ca: Mapped[str | None] = mapped_column(
        String(200), nullable=True, comment="父 CA（资源来源）"
    )
    parent_rrdp: Mapped[str | None] = mapped_column(
        String(512), nullable=True, comment="父 CA 的 RRDP notification URI"
    )
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, comment="是否启用"
    )
    description: Mapped[str | None] = mapped_column(Text, nullable=True, comment="描述")

    def __repr__(self) -> str:
        return f"<CAConnection(id={self.id}, name={self.name}, type={self.ca_type})>"
