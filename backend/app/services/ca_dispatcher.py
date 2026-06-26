"""CA 分发器：ROA 变更执行的统一 CA 入口。

负责：选 CA 连接 → 解密 token → 调对应 CA 客户端下发/撤销 ROA → 返回结果。
roa_change_service 的 _execute_create/_execute_modify/_execute_revoke 在本地
DB 写入后调用本分发器，将 ROA 真实下发到 RPKI CA（如 Krill）。

降级策略：CA 下发失败不阻断本地 DB 写入（ROA 变更请求状态置 ca_pending），
由 scheduler 重试；VRP 重建延后到 CA 确认成功。
"""

from __future__ import annotations

from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.stdlib import BoundLogger

from app.core.encryption import decrypt_data
from app.core.logging import get_logger
from app.models.ca_integration import CAConnection
from app.services.ca_integrations.krill_client import KrillClient, KrillRouteResult

logger: BoundLogger = get_logger("app.ca_dispatcher")


@dataclass
class CAResult:
    """CA 下发结果。"""

    success: bool
    ca_resource_id: str | None = None
    error: str | None = None


async def get_ca_connection(
    db: AsyncSession, ca_connection_id: int
) -> CAConnection | None:
    """查询启用的 CA 连接。"""
    stmt = select(CAConnection).where(
        CAConnection.id == ca_connection_id, CAConnection.enabled.is_(True)
    )
    result = await db.execute(stmt)
    return result.scalar_one_or_none()


async def _make_krill_client(conn: CAConnection) -> KrillClient:
    """从 CA 连接构造 Krill 客户端（解密 token）。"""
    token = decrypt_data(conn.token_encrypted)
    return KrillClient(
        base_url=conn.base_url,
        ca_handle=conn.ca_handle or "ca",
        token=token,
    )


async def publish_roa(
    db: AsyncSession,
    ca_connection_id: int,
    prefix: str,
    origin_as: int,
    max_length: int | None = None,
) -> CAResult:
    """向 CA 下发创建 ROA。

    Args:
        db: 异步数据库会话
        ca_connection_id: CA 连接 ID
        prefix: 前缀
        origin_as: 起源 AS
        max_length: 最大前缀长度

    Returns:
        下发结果，success 时 ca_resource_id 为 Krill route handle
    """
    conn = await get_ca_connection(db, ca_connection_id)
    if conn is None:
        return CAResult(success=False, error=f"CA 连接 {ca_connection_id} 不存在或未启用")

    if conn.ca_type != "krill":
        return CAResult(success=False, error=f"暂不支持的 CA 类型: {conn.ca_type}")

    try:
        client = await _make_krill_client(conn)
        result: KrillRouteResult = await client.add_roa(prefix, origin_as, max_length)
    except Exception as e:
        logger.error("CA 下发异常", ca_connection_id=ca_connection_id, error=str(e))
        return CAResult(success=False, error=str(e))

    return CAResult(
        success=result.success,
        ca_resource_id=result.route_handle,
        error=result.error,
    )


async def revoke_roa(
    db: AsyncSession,
    ca_connection_id: int,
    ca_resource_id: str,
) -> CAResult:
    """向 CA 撤销 ROA。

    Args:
        db: 异步数据库会话
        ca_connection_id: CA 连接 ID
        ca_resource_id: CA 侧路由标识（Krill route handle）

    Returns:
        撤销结果
    """
    conn = await get_ca_connection(db, ca_connection_id)
    if conn is None:
        return CAResult(success=False, error=f"CA 连接 {ca_connection_id} 不存在或未启用")

    if conn.ca_type != "krill":
        return CAResult(success=False, error=f"暂不支持的 CA 类型: {conn.ca_type}")

    try:
        client = await _make_krill_client(conn)
        result = await client.revoke_roa(ca_resource_id)
    except Exception as e:
        logger.error("CA 撤销异常", ca_connection_id=ca_connection_id, error=str(e))
        return CAResult(success=False, error=str(e))

    return CAResult(success=result.success, error=result.error)


async def update_roa(
    db: AsyncSession,
    ca_connection_id: int,
    old_ca_resource_id: str,
    prefix: str,
    origin_as: int,
    max_length: int | None = None,
) -> CAResult:
    """向 CA 更新 ROA（撤销旧 + 创建新）。"""
    conn = await get_ca_connection(db, ca_connection_id)
    if conn is None:
        return CAResult(success=False, error=f"CA 连接 {ca_connection_id} 不存在或未启用")

    if conn.ca_type != "krill":
        return CAResult(success=False, error=f"暂不支持的 CA 类型: {conn.ca_type}")

    try:
        client = await _make_krill_client(conn)
        result = await client.update_roa(old_ca_resource_id, prefix, origin_as, max_length)
    except Exception as e:
        logger.error("CA 更新异常", ca_connection_id=ca_connection_id, error=str(e))
        return CAResult(success=False, error=str(e))

    return CAResult(
        success=result.success,
        ca_resource_id=result.route_handle,
        error=result.error,
    )


__all__ = ["CAResult", "get_ca_connection", "publish_roa", "revoke_roa", "update_roa"]
