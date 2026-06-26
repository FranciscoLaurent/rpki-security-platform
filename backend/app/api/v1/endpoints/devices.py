"""网络设备采集 API 端点。

提供设备连接测试、BGP 路由/邻居/接口采集接口，复用 DeviceAdapterFactory
的 9 厂商适配器（netmiko SSH CLI）。
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.api.deps import require_permissions
from app.services.device_adapter_service import DeviceAdapterFactory, test_device_connection

router = APIRouter()

DEVICE_READ = "device:read"
DEVICE_WRITE = "device:write"


class DeviceConfig(BaseModel):
    """设备连接配置。"""

    vendor: str = Field(..., description="厂商：cisco/juniper/huawei/h3c/arista/nokia/frr/bird/openbgpd")
    endpoint: str = Field(..., description="设备 IP 或主机名")
    port: int = Field(22, description="SSH 端口")
    credentials: dict[str, Any] = Field(..., description="凭据：username/password/secret/key_file")
    connection_type: str = Field("cli", description="连接类型")
    model: str | None = None


class DeviceTestResponse(BaseModel):
    """设备连接测试响应。"""

    success: bool
    message: str
    vendor: str
    endpoint: str


@router.get("/vendors", response_model=list[str])
async def list_vendors(
    _: object = Depends(require_permissions(DEVICE_READ)),
) -> list[str]:
    """获取支持的设备厂商列表。"""
    return DeviceAdapterFactory.supported_vendors()


@router.post("/test", response_model=DeviceTestResponse)
async def test_connection(
    config: DeviceConfig,
    _: object = Depends(require_permissions(DEVICE_WRITE)),
) -> DeviceTestResponse:
    """测试设备连接（连接 + 获取 BGP 邻居验证连通性）。"""
    result = await test_device_connection(config.vendor, config.model_dump())
    return DeviceTestResponse(**result)


@router.post("/collect/routes", response_model=list[dict[str, Any]])
async def collect_routes(
    config: DeviceConfig,
    _: object = Depends(require_permissions(DEVICE_READ)),
) -> list[dict[str, Any]]:
    """从设备采集 BGP 路由表。"""
    try:
        adapter = DeviceAdapterFactory.create(config.vendor, config.model_dump())
        if not await adapter.connect():
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, "设备连接失败")
        try:
            routes = await adapter.get_routes()
            return routes
        finally:
            await adapter.disconnect()
    except ValueError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e)) from e


@router.post("/collect/neighbors", response_model=list[dict[str, Any]])
async def collect_neighbors(
    config: DeviceConfig,
    _: object = Depends(require_permissions(DEVICE_READ)),
) -> list[dict[str, Any]]:
    """从设备采集 BGP 邻居列表。"""
    try:
        adapter = DeviceAdapterFactory.create(config.vendor, config.model_dump())
        if not await adapter.connect():
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, "设备连接失败")
        try:
            neighbors = await adapter.get_bgp_neighbors()
            return neighbors
        finally:
            await adapter.disconnect()
    except ValueError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e)) from e


@router.post("/collect/interfaces", response_model=list[dict[str, Any]])
async def collect_interfaces(
    config: DeviceConfig,
    _: object = Depends(require_permissions(DEVICE_READ)),
) -> list[dict[str, Any]]:
    """从设备采集接口列表。"""
    try:
        adapter = DeviceAdapterFactory.create(config.vendor, config.model_dump())
        if not await adapter.connect():
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, "设备连接失败")
        try:
            interfaces = await adapter.get_interfaces()
            return interfaces
        finally:
            await adapter.disconnect()
    except ValueError as e:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, str(e)) from e
