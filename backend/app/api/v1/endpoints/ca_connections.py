"""CA 连接管理 API 端点。

提供 RPKI CA 连接（如 Krill）的 CRUD 与 ROA 下发测试接口。
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_permissions
from app.core.database import get_db
from app.core.encryption import encrypt_data
from app.models.ca_integration import CAConnection
from app.schemas.ca_integration import (
    CAConnectionCreate,
    CAConnectionResponse,
    CAConnectionUpdate,
    CAResultResponse,
    CARoutePublishRequest,
)
from app.services.ca_dispatcher import publish_roa

router = APIRouter()

CA_READ = "ca:read"
CA_WRITE = "ca:write"


@router.post("", response_model=CAConnectionResponse, status_code=status.HTTP_201_CREATED)
async def create_ca_connection(
    payload: CAConnectionCreate,
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(CA_WRITE)),
) -> CAConnection:
    """创建 CA 连接（token 加密存储）。"""
    conn = CAConnection(
        name=payload.name,
        ca_type=payload.ca_type,
        base_url=payload.base_url,
        ca_handle=payload.ca_handle,
        token_encrypted=encrypt_data(payload.token.get_secret_value()),
        parent_ca=payload.parent_ca,
        parent_rrdp=payload.parent_rrdp,
        enabled=payload.enabled,
        description=payload.description,
    )
    db.add(conn)
    await db.commit()
    await db.refresh(conn)
    return conn


@router.get("", response_model=list[CAConnectionResponse])
async def list_ca_connections(
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(CA_READ)),
) -> list[CAConnection]:
    """查询 CA 连接列表。"""
    stmt = select(CAConnection).order_by(CAConnection.id.desc())
    result = await db.execute(stmt)
    return list(result.scalars().all())


@router.get("/{conn_id}", response_model=CAConnectionResponse)
async def get_ca_connection_endpoint(
    conn_id: int,
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(CA_READ)),
) -> CAConnection:
    stmt = select(CAConnection).where(CAConnection.id == conn_id)
    result = await db.execute(stmt)
    conn = result.scalar_one_or_none()
    if conn is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"CA 连接 {conn_id} 不存在")
    return conn


@router.patch("/{conn_id}", response_model=CAConnectionResponse)
async def update_ca_connection(
    conn_id: int,
    payload: CAConnectionUpdate,
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(CA_WRITE)),
) -> CAConnection:
    stmt = select(CAConnection).where(CAConnection.id == conn_id)
    result = await db.execute(stmt)
    conn = result.scalar_one_or_none()
    if conn is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"CA 连接 {conn_id} 不存在")
    update_data = payload.model_dump(exclude_unset=True)
    if "token" in update_data and update_data["token"] is not None:
        token_secret = update_data.pop("token")
        conn.token_encrypted = encrypt_data(token_secret.get_secret_value())
    for field, value in update_data.items():
        setattr(conn, field, value)
    await db.commit()
    await db.refresh(conn)
    return conn


@router.delete("/{conn_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_ca_connection(
    conn_id: int,
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(CA_WRITE)),
) -> None:
    stmt = select(CAConnection).where(CAConnection.id == conn_id)
    result = await db.execute(stmt)
    conn = result.scalar_one_or_none()
    if conn is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"CA 连接 {conn_id} 不存在")
    await db.delete(conn)
    await db.commit()


@router.post("/{conn_id}/test-publish", response_model=CAResultResponse)
async def test_publish_roa(
    conn_id: int,
    payload: CARoutePublishRequest,
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(CA_WRITE)),
) -> CAResultResponse:
    """向 CA 测试下发一个 ROA（验证连接可达性）。

    注意：会真实在 CA 创建 ROA，仅用于测试连接。测试后应手动撤销。
    """
    result = await publish_roa(db, conn_id, payload.prefix, payload.origin_as, payload.max_length)
    return CAResultResponse(success=result.success, ca_resource_id=result.ca_resource_id, error=result.error)
