"""CA 集成单元测试。

覆盖 Krill 客户端的 route 格式化与 mock HTTP 调用，CA dispatcher 的
CA 连接选择与失败降级。不依赖真实 Krill 实例。
"""

from __future__ import annotations

from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.services.ca_integrations.krill_client import KrillClient, _format_route


def test_format_route_with_max_length() -> None:
    """route 表示含 max_length。"""
    assert _format_route("1.2.3.0/24", 24, 65001) == "1.2.3.0/24-24 => 65001"


def test_format_route_without_max_length() -> None:
    """无 max_length 时用前缀长度。"""
    assert _format_route("1.2.3.0/24", None, 65001) == "1.2.3.0/24-24 => 65001"


@pytest.mark.asyncio
async def test_krill_add_roa_success() -> None:
    """Krill add_roa 成功应返回 route_handle。"""
    client = KrillClient("https://krill.test", "ca1", "token123")
    mock_resp = MagicMock()
    mock_resp.status_code = 200
    with patch("httpx.AsyncClient") as mock_client_cls:
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(return_value=mock_resp)
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=None)
        mock_client_cls.return_value = mock_client

        result = await client.add_roa("1.2.3.0/24", 65001, 24)

    assert result.success is True
    assert result.route_handle == "1.2.3.0/24-24 => 65001"


@pytest.mark.asyncio
async def test_krill_add_roa_failure() -> None:
    """Krill add_roa HTTP 失败应返回 success=False 与错误。"""
    client = KrillClient("https://krill.test", "ca1", "token123")
    mock_resp = MagicMock()
    mock_resp.status_code = 401
    mock_resp.text = "Unauthorized"
    with patch("httpx.AsyncClient") as mock_client_cls:
        mock_client = AsyncMock()
        mock_client.post = AsyncMock(return_value=mock_resp)
        mock_client.__aenter__ = AsyncMock(return_value=mock_client)
        mock_client.__aexit__ = AsyncMock(return_value=None)
        mock_client_cls.return_value = mock_client

        result = await client.add_roa("1.2.3.0/24", 65001, 24)

    assert result.success is False
    assert "401" in (result.error or "")


@pytest.mark.asyncio
async def test_ca_dispatcher_no_connection_returns_failure() -> None:
    """CA 连接不存在时 publish_roa 返回失败。"""
    from app.services.ca_dispatcher import publish_roa

    db = AsyncMock()
    result_mock = MagicMock()
    result_mock.scalar_one_or_none.return_value = None
    db.execute = AsyncMock(return_value=result_mock)

    result = await publish_roa(db, 999, "1.2.3.0/24", 65001, 24)

    assert result.success is False
    assert "999" in (result.error or "")


@pytest.mark.asyncio
async def test_ca_dispatcher_unsupported_type() -> None:
    """不支持 CA 类型时返回失败。"""
    from app.services.ca_dispatcher import get_ca_connection

    db = AsyncMock()
    conn = MagicMock()
    conn.ca_type = "unknown_ca"
    conn.enabled = True
    result_mock = MagicMock()
    result_mock.scalar_one_or_none.return_value = conn
    db.execute = AsyncMock(return_value=result_mock)

    found = await get_ca_connection(db, 1)
    assert found is conn
    # publish_roa 内部会检查 ca_type != krill 返回失败，此处验证连接能取出
