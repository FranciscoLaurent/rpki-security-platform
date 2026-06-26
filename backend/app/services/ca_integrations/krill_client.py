"""NLnetLabs Krill RPKI CA 客户端。

通过 Krill REST API 真实下发/撤销 ROA，实现 ROA 变更闭环管控。

Krill API（v1）：
- 创建 ROA：``POST /api/v1/cas/{ca}/routes``
  body: ``{"route": "1.2.3.0/24-24 => 65001"}``（或 ``{"payload": {...}}``）
- 撤销 ROA：``DELETE /api/v1/cas/{ca}/routes/{route_handle}``
  route_handle 形如 ``1.2.3.0/24-24 => 65001``
- 认证：``Authorization: Bearer <token>``

参考：https://krill.docs.nlnetlabs.nl/
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx
from structlog.stdlib import BoundLogger

from app.core.logging import get_logger

logger: BoundLogger = get_logger("app.krill_client")

# HTTP 超时
_TIMEOUT = 30.0


@dataclass
class KrillRouteResult:
    """Krill ROA 操作结果。"""

    success: bool
    route_handle: str | None = None
    error: str | None = None
    raw: dict[str, Any] | None = None


def _format_route(prefix: str, max_length: int | None, origin_as: int) -> str:
    """格式化 Krill route 表示：``prefix-maxlen => origin_as``。"""
    ml = max_length if max_length is not None else int(prefix.split("/")[1])
    return f"{prefix}-{ml} => {origin_as}"


class KrillClient:
    """Krill RPKI CA REST API 客户端。

    每个实例绑定一个 CA 连接（base_url + ca_handle + token）。
    """

    def __init__(self, base_url: str, ca_handle: str, token: str) -> None:
        """初始化。

        Args:
            base_url: Krill 基础 URL（如 ``https://krill.example.com``）
            ca_handle: CA 名（Krill 中的 CA 标识）
            token: Bearer token
        """
        self._base_url = base_url.rstrip("/")
        self._ca_handle = ca_handle
        self._token = token

    def _headers(self) -> dict[str, str]:
        return {
            "Authorization": f"Bearer {self._token}",
            "Content-Type": "application/json",
        }

    def _routes_url(self) -> str:
        return f"{self._base_url}/api/v1/cas/{self._ca_handle}/routes"

    async def add_roa(
        self, prefix: str, origin_as: int, max_length: int | None = None
    ) -> KrillRouteResult:
        """创建 ROA。

        Args:
            prefix: 前缀（如 ``1.2.3.0/24``）
            origin_as: 起源 AS
            max_length: 最大前缀长度（None 用前缀长度）

        Returns:
            操作结果，success 时 route_handle 为 Krill 的路由标识
        """
        route_str = _format_route(prefix, max_length, origin_as)
        payload = {"route": route_str}
        try:
            async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
                resp = await client.post(self._routes_url(), json=payload, headers=self._headers())
        except Exception as e:
            logger.error("Krill add_roa 网络异常", prefix=prefix, error=str(e))
            return KrillRouteResult(success=False, error=f"网络异常: {e}")

        if resp.status_code in (200, 201, 204):
            logger.info("Krill ROA 创建成功", prefix=prefix, origin_as=origin_as, route=route_str)
            return KrillRouteResult(success=True, route_handle=route_str)
        logger.warning(
            "Krill add_roa 失败",
            prefix=prefix,
            status_code=resp.status_code,
            response=resp.text[:500],
        )
        return KrillRouteResult(
            success=False,
            error=f"HTTP {resp.status_code}: {resp.text[:200]}",
        )

    async def update_roa(
        self,
        old_route_handle: str,
        prefix: str,
        origin_as: int,
        max_length: int | None = None,
    ) -> KrillRouteResult:
        """更新 ROA（先撤销旧路由再创建新路由，Krill 无原子更新）。"""
        revoke_result = await self.revoke_roa(old_route_handle)
        if not revoke_result.success:
            return revoke_result
        return await self.add_roa(prefix, origin_as, max_length)

    async def revoke_roa(self, route_handle: str) -> KrillRouteResult:
        """撤销 ROA。

        Args:
            route_handle: Krill 路由标识（``prefix-maxlen => origin_as``）

        Returns:
            操作结果
        """
        # route_handle 含空格与特殊字符，需 URL 编码
        from urllib.parse import quote

        encoded = quote(route_handle, safe="")
        url = f"{self._routes_url()}/{encoded}"
        try:
            async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
                resp = await client.delete(url, headers=self._headers())
        except Exception as e:
            logger.error("Krill revoke_roa 网络异常", route_handle=route_handle, error=str(e))
            return KrillRouteResult(success=False, error=f"网络异常: {e}")

        if resp.status_code in (200, 204):
            logger.info("Krill ROA 撤销成功", route_handle=route_handle)
            return KrillRouteResult(success=True, route_handle=route_handle)
        logger.warning(
            "Krill revoke_roa 失败",
            route_handle=route_handle,
            status_code=resp.status_code,
            response=resp.text[:500],
        )
        return KrillRouteResult(
            success=False,
            error=f"HTTP {resp.status_code}: {resp.text[:200]}",
        )

    async def list_routes(self) -> KrillRouteResult:
        """列出 CA 当前所有 ROA（用于对账）。"""
        try:
            async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
                resp = await client.get(self._routes_url(), headers=self._headers())
        except Exception as e:
            return KrillRouteResult(success=False, error=f"网络异常: {e}")
        if resp.status_code == 200:
            return KrillRouteResult(success=True, raw=resp.json())
        return KrillRouteResult(
            success=False,
            error=f"HTTP {resp.status_code}: {resp.text[:200]}",
        )


__all__ = ["KrillClient", "KrillRouteResult"]
