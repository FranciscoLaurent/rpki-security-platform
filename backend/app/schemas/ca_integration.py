"""CA 连接 Pydantic 模式。"""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, SecretStr


class CAConnectionBase(BaseModel):
    """CA 连接基础字段。"""

    name: str = Field(..., max_length=200, description="连接名称")
    ca_type: str = Field("krill", max_length=50, description="CA 类型：krill/magpie/other")
    base_url: str = Field(..., max_length=512, description="CA API 基础 URL")
    ca_handle: str | None = Field(None, max_length=200, description="CA 句柄（Krill CA 名）")
    token: SecretStr = Field(..., description="API token（明文传入，存储时加密）")
    parent_ca: str | None = Field(None, max_length=200, description="父 CA")
    parent_rrdp: str | None = Field(None, max_length=512, description="父 CA RRDP URI")
    enabled: bool = Field(True, description="是否启用")
    description: str | None = None


class CAConnectionCreate(CAConnectionBase):
    """创建 CA 连接。"""


class CAConnectionUpdate(BaseModel):
    """更新 CA 连接（token 可选，不传则不变）。"""

    name: str | None = Field(None, max_length=200)
    base_url: str | None = Field(None, max_length=512)
    ca_handle: str | None = Field(None, max_length=200)
    token: SecretStr | None = None
    parent_ca: str | None = None
    parent_rrdp: str | None = None
    enabled: bool | None = None
    description: str | None = None


class CAConnectionResponse(BaseModel):
    """CA 连接响应（不含 token 明文）。"""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    ca_type: str
    base_url: str
    ca_handle: str | None = None
    parent_ca: str | None = None
    parent_rrdp: str | None = None
    enabled: bool
    description: str | None = None
    tenant_id: int | None = None
    created_at: datetime
    updated_at: datetime


class CARoutePublishRequest(BaseModel):
    """向 CA 下发 ROA 请求。"""

    prefix: str = Field(..., description="前缀")
    origin_as: int = Field(..., description="起源 AS")
    max_length: int | None = Field(None, description="最大前缀长度")


class CAResultResponse(BaseModel):
    """CA 操作结果响应。"""

    success: bool
    ca_resource_id: str | None = None
    error: str | None = None
