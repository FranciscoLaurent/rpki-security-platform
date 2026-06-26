"""企业 SSO API 端点。

提供 OIDC 授权码流程回调与 LDAP 登录接口，认证成功后签发本平台 JWT。

- OIDC：前端跳转 :meth:`oidc_login` 返回的 IdP 授权 URL → 用户在 IdP 登录 →
  IdP 回调前端 → 前端拿 code 调 :meth:`oidc_callback` 换平台 token。
- LDAP：前端直接调 :meth:`ldap_login` 传 username/password。

SSO 用户首次登录自动创建本地用户（从 IdP/LDAP 同步用户名/邮箱）。
"""

from __future__ import annotations

import secrets
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.database import get_db
from app.core.identity_providers import LDAPProvider, OIDCProvider
from app.core.logging import get_logger
from app.core.security import get_password_hash
from app.models.user import User
from app.services.auth_service import create_user_access_token, create_user_refresh_token

logger = get_logger("app.sso")

router = APIRouter()


# ──────────────────────────────────────────────
# 请求/响应模型
# ──────────────────────────────────────────────


class OIDCConfig(BaseModel):
    """OIDC 提供商配置（运行时传入，生产应从 identity_provider_configs 表读）。"""

    client_id: str
    client_secret: str
    issuer: str
    redirect_uri: str
    authorize_url: str | None = None
    token_url: str | None = None
    userinfo_url: str | None = None


class OIDCCallbackRequest(BaseModel):
    """OIDC 授权码回调请求。"""

    code: str = Field(..., description="IdP 返回的授权码")
    state: str | None = None
    config: OIDCConfig


class LDAPLoginRequest(BaseModel):
    """LDAP 登录请求。"""

    username: str
    password: str
    server_url: str = Field(..., description="LDAP 服务器 URL")
    base_dn: str = Field(..., description="搜索 base DN")
    bind_dn: str | None = None
    bind_password: str | None = None
    user_filter: str = Field("(uid={username})", description="用户搜索过滤器")


class TokenResponse(BaseModel):
    """登录成功响应（与 /auth/login 一致）。"""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int
    username: str


# ──────────────────────────────────────────────
# 用户 get_or_create
# ──────────────────────────────────────────────


async def _get_or_create_user(
    db: AsyncSession, username: str, email: str | None, full_name: str | None
) -> User:
    """SSO 用户首次登录自动创建本地用户（随机密码，禁用本地密码登录）。"""
    stmt = select(User).where(User.username == username)
    result = await db.execute(stmt)
    user = result.scalar_one_or_none()
    if user is not None:
        return user

    # 取默认租户（User 本身无 tenant_id 字段，租户关系通过 TenantMember 维护，
    # 此处仅创建用户账号，租户关联可在首次登录后由管理员配置）
    user = User(
        username=username,
        email=email or f"{username}@sso.local",
        full_name=full_name,
        hashed_password=get_password_hash(secrets.token_urlsafe(32)),  # 随机密码，禁用本地密码登录
        is_active=True,
        is_superuser=False,
    )
    db.add(user)
    await db.flush()
    await db.commit()
    await db.refresh(user)
    logger.info("SSO 用户自动创建", username=username, user_id=user.id)
    return user


# ──────────────────────────────────────────────
# OIDC
# ──────────────────────────────────────────────


@router.post("/oidc/authorize")
async def oidc_login(config: OIDCConfig) -> dict[str, str]:
    """生成 OIDC 授权 URL，前端重定向到该 URL 让用户在 IdP 登录。"""
    provider = OIDCProvider(config.model_dump())
    state = secrets.token_urlsafe(16)
    url = provider.get_authorization_url(state)
    return {"authorize_url": url, "state": state}


@router.post("/oidc/callback", response_model=TokenResponse)
async def oidc_callback(
    payload: OIDCCallbackRequest,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    """OIDC 授权码回调：用 code 换 IdP token → 查 userinfo → 签发平台 token。"""
    provider = OIDCProvider(payload.config.model_dump())
    try:
        user_info: dict[str, Any] = await provider.authenticate({"code": payload.code})
    except (ValueError, RuntimeError) as e:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, f"OIDC 认证失败: {e}") from e

    user = await _get_or_create_user(
        db, user_info["username"], user_info.get("email"), user_info.get("full_name")
    )
    access_token, expires_in = create_user_access_token(user)
    refresh_token = create_user_refresh_token(user)
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=expires_in,
        username=user.username,
    )


# ──────────────────────────────────────────────
# LDAP
# ──────────────────────────────────────────────


@router.post("/ldap/login", response_model=TokenResponse)
async def ldap_login(
    payload: LDAPLoginRequest,
    db: AsyncSession = Depends(get_db),
) -> TokenResponse:
    """LDAP 登录：绑定认证 → 签发平台 token。"""
    provider = LDAPProvider(payload.model_dump(exclude={"username", "password"}))
    try:
        user_info: dict[str, Any] = await provider.authenticate(
            {"username": payload.username, "password": payload.password}
        )
    except (ValueError, RuntimeError) as e:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, f"LDAP 认证失败: {e}") from e

    user = await _get_or_create_user(
        db, user_info["username"], user_info.get("email"), user_info.get("full_name")
    )
    access_token, expires_in = create_user_access_token(user)
    refresh_token = create_user_refresh_token(user)
    return TokenResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=expires_in,
        username=user.username,
    )
