"""Playbook 管理 API 端点。

提供 Playbook 与 SLA 策略的 CRUD，以及处置动作的人工执行接口。

注意：本端点模块需在路由聚合处显式 ``include_router``。
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_permissions
from app.core.database import get_db
from app.models.playbook import Playbook, SLAPolicy
from app.schemas.playbook import (
    PlaybookCreate,
    PlaybookResponse,
    PlaybookUpdate,
    SLAPolicyCreate,
    SLAPolicyResponse,
    SLAPolicyUpdate,
)

router = APIRouter()

# 权限码（字符串字面量，不修改共享 rbac.py）
PLAYBOOK_READ = "playbook:read"
PLAYBOOK_WRITE = "playbook:write"


# ──────────────────────────────────────────────
# Playbook CRUD
# ──────────────────────────────────────────────


@router.post(
    "",
    response_model=PlaybookResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_playbook(
    payload: PlaybookCreate,
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(PLAYBOOK_WRITE)),
) -> Playbook:
    """创建 Playbook。"""
    playbook = Playbook(
        name=payload.name,
        description=payload.description,
        alert_type=payload.alert_type,
        severity=payload.severity,
        actions=[a.model_dump() for a in payload.actions],
        enabled=payload.enabled,
        require_approval=payload.require_approval,
    )
    db.add(playbook)
    await db.commit()
    await db.refresh(playbook)
    return playbook


@router.get("", response_model=list[PlaybookResponse])
async def list_playbooks(
    alert_type: str | None = Query(None, description="按告警类型过滤"),
    enabled: bool | None = Query(None, description="按启用状态过滤"),
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(PLAYBOOK_READ)),
) -> list[Playbook]:
    """查询 Playbook 列表。"""
    stmt = select(Playbook)
    if alert_type is not None:
        stmt = stmt.where(Playbook.alert_type == alert_type)
    if enabled is not None:
        stmt = stmt.where(Playbook.enabled.is_(enabled))
    stmt = stmt.order_by(Playbook.id.desc())
    result = await db.execute(stmt)
    return list(result.scalars().all())


@router.get("/{playbook_id}", response_model=PlaybookResponse)
async def get_playbook(
    playbook_id: int,
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(PLAYBOOK_READ)),
) -> Playbook:
    """查询单个 Playbook。"""
    stmt = select(Playbook).where(Playbook.id == playbook_id)
    result = await db.execute(stmt)
    playbook = result.scalar_one_or_none()
    if playbook is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Playbook {playbook_id} 不存在")
    return playbook


@router.patch("/{playbook_id}", response_model=PlaybookResponse)
async def update_playbook(
    playbook_id: int,
    payload: PlaybookUpdate,
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(PLAYBOOK_WRITE)),
) -> Playbook:
    """更新 Playbook。"""
    stmt = select(Playbook).where(Playbook.id == playbook_id)
    result = await db.execute(stmt)
    playbook = result.scalar_one_or_none()
    if playbook is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Playbook {playbook_id} 不存在")

    update_data = payload.model_dump(exclude_unset=True)
    if "actions" in update_data and update_data["actions"] is not None:
        update_data["actions"] = [a.model_dump() for a in payload.actions]  # type: ignore[union-attr]
    for field, value in update_data.items():
        setattr(playbook, field, value)
    await db.commit()
    await db.refresh(playbook)
    return playbook


@router.delete("/{playbook_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_playbook(
    playbook_id: int,
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(PLAYBOOK_WRITE)),
) -> None:
    """删除 Playbook。"""
    stmt = select(Playbook).where(Playbook.id == playbook_id)
    result = await db.execute(stmt)
    playbook = result.scalar_one_or_none()
    if playbook is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"Playbook {playbook_id} 不存在")
    await db.delete(playbook)
    await db.commit()


# ──────────────────────────────────────────────
# SLA 策略 CRUD
# ──────────────────────────────────────────────


@router.get("/sla/policies", response_model=list[SLAPolicyResponse])
async def list_sla_policies(
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(PLAYBOOK_READ)),
) -> list[SLAPolicy]:
    """查询所有 SLA 策略。"""
    stmt = select(SLAPolicy).order_by(SLAPolicy.severity)
    result = await db.execute(stmt)
    return list(result.scalars().all())


@router.post("/sla/policies", response_model=SLAPolicyResponse, status_code=status.HTTP_201_CREATED)
async def create_sla_policy(
    payload: SLAPolicyCreate,
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(PLAYBOOK_WRITE)),
) -> SLAPolicy:
    """创建 SLA 策略。"""
    policy = SLAPolicy(
        severity=payload.severity,
        response_minutes=payload.response_minutes,
        resolution_minutes=payload.resolution_minutes,
        description=payload.description,
    )
    db.add(policy)
    await db.commit()
    await db.refresh(policy)
    return policy


@router.patch("/sla/policies/{policy_id}", response_model=SLAPolicyResponse)
async def update_sla_policy(
    policy_id: int,
    payload: SLAPolicyUpdate,
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(PLAYBOOK_WRITE)),
) -> SLAPolicy:
    """更新 SLA 策略。"""
    stmt = select(SLAPolicy).where(SLAPolicy.id == policy_id)
    result = await db.execute(stmt)
    policy = result.scalar_one_or_none()
    if policy is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, f"SLA 策略 {policy_id} 不存在")
    update_data = payload.model_dump(exclude_unset=True)
    for field, value in update_data.items():
        setattr(policy, field, value)
    await db.commit()
    await db.refresh(policy)
    return policy
