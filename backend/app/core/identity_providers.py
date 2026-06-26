"""身份提供商（IdP）接口预留：OIDC / SAML / LDAP。

当前为占位实现，后续接入具体协议时替换 TODO 部分。
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class IdentityProvider(ABC):
    """身份提供商抽象基类。

    所有第三方身份认证提供商需实现此接口。
    """

    @abstractmethod
    async def authenticate(self, credentials: dict[str, Any]) -> dict[str, Any]:
        """认证用户凭据。

        Args:
            credentials: 认证凭据（用户名/密码、令牌等，具体由子类定义）

        Returns:
            用户信息字典，至少包含 ``username``、``email`` 字段。

        Raises:
            AuthenticationError: 认证失败时抛出。
        """
        ...

    @abstractmethod
    async def get_user_info(self, token: str) -> dict[str, Any]:
        """根据令牌获取用户信息。

        Args:
            token: 认证令牌（access token 或 SAML assertion 等）

        Returns:
            用户信息字典。
        """
        ...


class OIDCProvider(IdentityProvider):
    """OpenID Connect 身份提供商（authlib 实现）。

    支持授权码流程（用于 SSO 跳转）与 userinfo 查询。配置含
    ``client_id``/``client_secret``/``issuer``/``redirect_uri``。
    """

    def __init__(self, config: dict[str, Any]) -> None:
        """初始化 OIDC 提供商。

        Args:
            config: OIDC 配置，包含 client_id/client_secret/issuer/redirect_uri
        """
        self.config = config

    def _get_oauth(self) -> Any:
        """构造 authlib OAuth 客户端（延迟导入避免未装时影响其他 provider）。"""
        from authlib.integrations.httpx_client import AsyncOAuth2Client

        return AsyncOAuth2Client(
            client_id=self.config.get("client_id"),
            client_secret=self.config.get("client_secret"),
        )

    def get_authorization_url(self, state: str) -> str:
        """生成授权码流程的跳转 URL（前端重定向到 IdP 登录）。

        Args:
            state: OAuth state（防 CSRF）

        Returns:
            IdP 授权端点 URL
        """
        issuer = self.config.get("issuer", "").rstrip("/")
        authorize_url = self.config.get(
            "authorize_url", f"{issuer}/oauth2/authorize"
        )
        from urllib.parse import urlencode

        params = urlencode(
            {
                "response_type": "code",
                "client_id": self.config.get("client_id"),
                "redirect_uri": self.config.get("redirect_uri"),
                "scope": "openid profile email",
                "state": state,
            }
        )
        return f"{authorize_url}?{params}"

    async def authenticate(self, credentials: dict[str, Any]) -> dict[str, Any]:
        """授权码流程：用 code 换取 token 并返回用户信息。

        credentials 需含 ``code``（授权码）与可选 ``state``。
        """
        code = credentials.get("code")
        if not code:
            raise ValueError("OIDC 授权码流程需要 code")

        issuer = self.config.get("issuer", "").rstrip("/")
        token_url = self.config.get("token_url", f"{issuer}/oauth2/token")

        client = self._get_oauth()
        try:
            token = await client.fetch_token(
                token_url,
                code=code,
                redirect_uri=self.config.get("redirect_uri"),
            )
        except Exception as e:
            raise RuntimeError(f"OIDC 令牌交换失败: {e}") from e
        finally:
            await client.aclose()

        access_token = token.get("access_token")
        if not access_token:
            raise RuntimeError("OIDC 未返回 access_token")

        return await self.get_user_info(access_token)

    async def get_user_info(self, token: str) -> dict[str, Any]:
        """调用 OIDC userinfo 端点获取用户信息。"""
        issuer = self.config.get("issuer", "").rstrip("/")
        userinfo_url = self.config.get("userinfo_url", f"{issuer}/userinfo")

        import httpx

        async with httpx.AsyncClient(timeout=15.0) as http_client:
            resp = await http_client.get(
                userinfo_url,
                headers={"Authorization": f"Bearer {token}"},
            )
        if resp.status_code != 200:
            raise RuntimeError(f"OIDC userinfo 失败: HTTP {resp.status_code}")
        info = resp.json()
        # 标准化字段
        return {
            "username": info.get("preferred_username") or info.get("sub"),
            "email": info.get("email"),
            "full_name": info.get("name"),
            "raw": info,
        }


class SAMLProvider(IdentityProvider):
    """SAML 2.0 身份提供商（占位实现）。

    TODO: 接入 SAML 协议，使用 ``python3-saml`` 或 ``pysaml2`` 实现：
      - SP 元数据生成
      - IdP 发起 / SP 发起的 SSO
      - SAML 断言解析与验证
      - 单点登出（SLO）
    """

    def __init__(self, config: dict[str, Any]) -> None:
        """初始化 SAML 提供商。

        Args:
            config: SAML 配置，包含 ``entity_id``、``sso_url``、
                ``certificate``、``private_key`` 等。
        """
        self.config = config

    async def authenticate(self, credentials: dict[str, Any]) -> dict[str, Any]:
        """TODO: 解析 SAML 断言并认证用户。"""
        raise NotImplementedError("SAML 认证尚未实现")

    async def get_user_info(self, token: str) -> dict[str, Any]:
        """TODO: 从 SAML 断言中提取用户属性。"""
        raise NotImplementedError("SAML 用户信息查询尚未实现")


class LDAPProvider(IdentityProvider):
    """LDAP 身份提供商（ldap3 实现）。

    通过 LDAP 简单绑定认证用户，并按 ``user_filter`` 搜索获取属性。
    配置含 ``server_url``/``base_dn``/``bind_dn``/``bind_password``/``user_filter``。
    """

    def __init__(self, config: dict[str, Any]) -> None:
        """初始化 LDAP 提供商。

        Args:
            config: LDAP 配置
        """
        self.config = config

    async def authenticate(self, credentials: dict[str, Any]) -> dict[str, Any]:
        """通过 LDAP 绑定认证用户。

        credentials 需含 ``username``/``password``。先用 bind_dn 搜索用户 DN，
        再用用户 DN + 密码绑定验证。
        """
        import asyncio

        from ldap3 import ALL, Connection, Server

        username = credentials.get("username")
        password = credentials.get("password")
        if not username or not password:
            raise ValueError("LDAP 认证需要 username 与 password")

        server = Server(self.config.get("server_url"), get_info=ALL)
        base_dn = self.config.get("base_dn", "")
        user_filter = self.config.get("user_filter", "(uid={username})")
        bind_dn = self.config.get("bind_dn")
        bind_password = self.config.get("bind_password")

        def _ldap_auth() -> dict[str, Any]:
            # 1. 用服务账号绑定搜索用户 DN
            with Connection(server, user=bind_dn, password=bind_password) as conn:
                if not conn.bind():
                    raise RuntimeError("LDAP 服务账号绑定失败")
                search_filter = user_filter.replace("{username}", username)
                conn.search(base_dn, search_filter, attributes=["*"])
                if not conn.entries:
                    raise RuntimeError(f"LDAP 未找到用户: {username}")
                user_dn = conn.entries[0].entry_dn
                user_attrs = dict(conn.entries[0].entry_attributes_as_dict)

            # 2. 用用户 DN + 密码绑定验证
            with Connection(server, user=user_dn, password=password) as conn:
                if not conn.bind():
                    raise RuntimeError("LDAP 用户名或密码错误")

            return {
                "username": username,
                "email": (user_attrs.get("mail") or [None])[0],
                "full_name": (user_attrs.get("cn") or [None])[0],
                "dn": user_dn,
                "raw": user_attrs,
            }

        try:
            return await asyncio.to_thread(_ldap_auth)
        except RuntimeError:
            raise
        except Exception as e:
            raise RuntimeError(f"LDAP 认证异常: {e}") from e

    async def get_user_info(self, token: str) -> dict[str, Any]:
        """LDAP 不支持 token 查询，token 视作用户名重新搜索。"""
        # LDAP 无 token 概念，token 视为 username 重新绑定查询
        return await self.authenticate({"username": token, "password": ""})


class IdentityProviderFactory:
    """身份提供商工厂，根据配置创建对应 provider 实例。"""

    _registry: dict[str, type[IdentityProvider]] = {
        "oidc": OIDCProvider,
        "saml": SAMLProvider,
        "ldap": LDAPProvider,
    }

    @classmethod
    def create(cls, provider_type: str, config: dict[str, Any]) -> IdentityProvider:
        """根据类型创建身份提供商实例。

        Args:
            provider_type: 提供商类型（``oidc`` / ``saml`` / ``ldap``）
            config: 提供商配置

        Returns:
            身份提供商实例

        Raises:
            ValueError: 不支持的提供商类型。
        """
        provider_class = cls._registry.get(provider_type.lower())
        if provider_class is None:
            raise ValueError(
                f"不支持的身份提供商类型: {provider_type}，可选: {', '.join(cls._registry.keys())}"
            )
        return provider_class(config)

    @classmethod
    def register(cls, provider_type: str, provider_class: type[IdentityProvider]) -> None:
        """注册自定义身份提供商。"""
        cls._registry[provider_type.lower()] = provider_class
