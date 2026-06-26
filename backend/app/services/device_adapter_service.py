"""多厂商网络设备适配器。

通过 SSH CLI（netmiko）从不同厂商网络设备采集 BGP 数据，统一抽象基类
提供通用 SSH 执行与输出解析，各厂商子类只声明 netmiko ``device_type``
与命令模板（show route/neighbors/interfaces）。

支持的厂商：
- Cisco (IOS/XE/XR/NX-OS)  - Juniper (JunOS)  - Huawei (VRP)
- H3C (Comware)  - Arista (EOS)  - Nokia (SR OS)
- FRR (FRRouting)  - BIRD  - OpenBGPD

netmiko 覆盖主流商用厂商；FRR/BIRD/OpenBGPD 为开源路由守护进程，用
本地或远程 vtysh/birdc/bgpctl 命令。
"""

from __future__ import annotations

import re
from typing import Any

from structlog.stdlib import BoundLogger

from app.core.logging import get_logger

logger: BoundLogger = get_logger("app.device_adapter")


# ──────────────────────────────────────────────
# 基类
# ──────────────────────────────────────────────


class DeviceAdapterBase:
    """设备适配器基类。

    子类需声明 :attr:`netmiko_device_type` 与 :attr:`commands` 命令模板。
    连接、命令执行、输出解析由基类统一实现（基于 netmiko SSH CLI）。
    """

    #: netmiko 设备类型（如 "cisco_ios"、"juniper_junos"）
    netmiko_device_type: str = "autodetect"
    #: 命令模板：get_routes/get_bgp_neighbors/get_interfaces 用的 CLI 命令
    commands: dict[str, str] = {
        "routes": "show ip bgp",
        "neighbors": "show ip bgp summary",
        "interfaces": "show ip interface brief",
    }

    def __init__(self, config: dict[str, Any]) -> None:
        """初始化设备适配器。

        Args:
            config: 设备配置字典，包含 endpoint/port/credentials/connection_type/model
        """
        self._config = config
        self._endpoint: str = config.get("endpoint", "")
        self._port: int = config.get("port", 22)
        self._credentials: dict[str, Any] = config.get("credentials", {})
        self._connection_type: str = config.get("connection_type", "cli")
        self._model: str | None = config.get("model")
        self._connected: bool = False
        self._connection: Any = None  # netmiko BaseConnection

    async def connect(self) -> bool:
        """通过 netmiko SSH 连接设备。

        credentials 需含 ``username``/``password``，可选 ``secret``（enable 密码）、
        ``key_file``（SSH 私钥）。连接在线程池执行避免阻塞事件循环。
        """
        import asyncio

        from netmiko import ConnectHandler, NetmikoAuthenticationException, NetmikoTimeoutException

        device = {
            "device_type": self.netmiko_device_type,
            "host": self._endpoint,
            "port": self._port,
            "username": self._credentials.get("username", ""),
            "password": self._credentials.get("password", ""),
        }
        if self._credentials.get("secret"):
            device["secret"] = self._credentials["secret"]
        if self._credentials.get("key_file"):
            device["use_keys"] = True
            device["key_file"] = self._credentials["key_file"]

        try:
            self._connection = await asyncio.to_thread(ConnectHandler, **device)
            self._connected = True
            logger.info("设备连接成功", endpoint=self._endpoint, type=self.netmiko_device_type)
            return True
        except (NetmikoTimeoutException, NetmikoAuthenticationException) as e:
            logger.warning("设备连接失败", endpoint=self._endpoint, error=str(e))
            self._connected = False
            return False
        except Exception as e:
            logger.warning("设备连接异常", endpoint=self._endpoint, error=str(e))
            self._connected = False
            return False

    async def disconnect(self) -> None:
        """断开连接。"""
        if self._connection is not None:
            try:
                self._connection.disconnect()
            except Exception as e:
                logger.debug("断开连接异常（忽略）", error=str(e))
            self._connection = None
        self._connected = False

    async def _send_command(self, command: str) -> str:
        """在线程池执行 CLI 命令并返回原始输出。"""
        import asyncio

        if self._connection is None:
            raise RuntimeError("未连接设备，请先调用 connect()")
        return await asyncio.to_thread(self._connection.send_command, command)

    async def get_routes(self) -> list[dict[str, Any]]:
        """获取 BGP 路由表。

        返回原始 ``show ip bgp`` 输出解析为路由列表（prefix/origin_as/as_path）。
        不同厂商输出格式差异大，此处返回轻量解析结果，复杂场景建议用 BMP/NETCONF。
        """
        output = await self._send_command(self.commands["routes"])
        return self._parse_routes(output)

    async def get_bgp_neighbors(self) -> list[dict[str, Any]]:
        """获取 BGP 邻居列表。"""
        output = await self._send_command(self.commands["neighbors"])
        return self._parse_bgp_neighbors(output)

    async def get_interfaces(self) -> list[dict[str, Any]]:
        """获取接口列表。"""
        output = await self._send_command(self.commands["interfaces"])
        return self._parse_interfaces(output)

    def is_connected(self) -> bool:
        """是否已连接。"""
        return self._connected

    @property
    def endpoint(self) -> str:
        """设备端点。"""
        return self._endpoint

    # ──────────────────────────────────────────────
    # 输出解析（子类可覆写以适配厂商格式）
    # ──────────────────────────────────────────────

    def _parse_routes(self, output: str) -> list[dict[str, Any]]:
        """解析路由表输出（默认提取含前缀的行，子类可覆写精确解析）。"""
        routes: list[dict[str, Any]] = []
        # 通用：匹配 x.x.x.x/nn 或 x.x.x.x 形式的前缀
        prefix_re = re.compile(r"(\d+\.\d+\.\d+\.\d+/\d+|\d+\.\d+\.\d+\.\d+)")
        for line in output.splitlines():
            m = prefix_re.search(line)
            if m:
                routes.append({"prefix": m.group(1), "raw": line.strip()})
        return routes

    def _parse_bgp_neighbors(self, output: str) -> list[dict[str, Any]]:
        """解析 BGP 邻居输出（默认提取 IP 邻居）。"""
        neighbors: list[dict[str, Any]] = []
        ip_re = re.compile(r"(\d+\.\d+\.\d+\.\d+)")
        for line in output.splitlines():
            m = ip_re.search(line)
            if m and m.group(1) not in ("0.0.0.0",):
                neighbors.append({"peer": m.group(1), "raw": line.strip()})
        return neighbors

    def _parse_interfaces(self, output: str) -> list[dict[str, Any]]:
        """解析接口输出。"""
        interfaces: list[dict[str, Any]] = []
        for line in output.splitlines():
            if line.strip() and not line.startswith("Interface") and not line.startswith("-"):
                parts = line.split()
                if parts:
                    interfaces.append({"name": parts[0], "raw": line.strip()})
        return interfaces


# ──────────────────────────────────────────────
# 各厂商适配器（声明 device_type 与命令模板）
# ──────────────────────────────────────────────


class CiscoAdapter(DeviceAdapterBase):
    """Cisco IOS/XE/XR/NX-OS 适配器。"""

    netmiko_device_type = "cisco_ios"
    commands = {
        "routes": "show ip bgp",
        "neighbors": "show ip bgp summary",
        "interfaces": "show ip interface brief",
    }


class JuniperAdapter(DeviceAdapterBase):
    """Juniper JunOS 适配器。"""

    netmiko_device_type = "juniper_junos"
    commands = {
        "routes": "show route protocol bgp",
        "neighbors": "show bgp summary",
        "interfaces": "show interfaces terse",
    }


class HuaweiAdapter(DeviceAdapterBase):
    """Huawei VRP 适配器。"""

    netmiko_device_type = "huawei"
    commands = {
        "routes": "display bgp routing-table",
        "neighbors": "display bgp peer",
        "interfaces": "display interface brief",
    }


class H3CAdapter(DeviceAdapterBase):
    """H3C Comware 适配器。"""

    netmiko_device_type = "hp_comware"
    commands = {
        "routes": "display bgp routing-table",
        "neighbors": "display bgp peer",
        "interfaces": "display interface brief",
    }


class AristaAdapter(DeviceAdapterBase):
    """Arista EOS 适配器。"""

    netmiko_device_type = "arista_eos"
    commands = {
        "routes": "show ip bgp",
        "neighbors": "show ip bgp summary",
        "interfaces": "show ip interface brief",
    }


class NokiaAdapter(DeviceAdapterBase):
    """Nokia SR OS 适配器（SSH CLI）。"""

    netmiko_device_type = "nokia_sros"
    commands = {
        "routes": "show router bgp routes",
        "neighbors": "show router bgp summary",
        "interfaces": "show router interface",
    }


# ──────────────────────────────────────────────
# 开源路由守护进程（本地或远程 vtysh/birdc/bgpctl）
# ──────────────────────────────────────────────


class _LocalCommandAdapter(DeviceAdapterBase):
    """开源守护进程基类：通过 SSH 到主机执行守护进程 CLI（vtysh/birdc/bgpctl）。"""

    daemon_cli: str = ""  # 子类声明：vtysh / birdc / bgpctl

    async def connect(self) -> bool:
        """通过 SSH 连接到运行守护进程的主机。"""
        import asyncio

        from netmiko import ConnectHandler

        device = {
            "device_type": "linux",
            "host": self._endpoint,
            "port": self._port,
            "username": self._credentials.get("username", ""),
            "password": self._credentials.get("password", ""),
        }
        try:
            self._connection = await asyncio.to_thread(ConnectHandler, **device)
            self._connected = True
            logger.info("守护进程主机连接成功", endpoint=self._endpoint, daemon=self.daemon_cli)
            return True
        except Exception as e:
            logger.warning("守护进程主机连接失败", endpoint=self._endpoint, error=str(e))
            self._connected = False
            return False

    async def _send_daemon_command(self, cmd: str) -> str:
        """执行守护进程命令（如 vtysh -c 'show ip bgp'）。"""
        full_cmd = f"{self.daemon_cli} -c {cmd!r}"
        return await self._send_command(full_cmd)

    async def get_routes(self) -> list[dict[str, Any]]:
        output = await self._send_daemon_command(self.commands["routes"])
        return self._parse_routes(output)

    async def get_bgp_neighbors(self) -> list[dict[str, Any]]:
        output = await self._send_daemon_command(self.commands["neighbors"])
        return self._parse_bgp_neighbors(output)

    async def get_interfaces(self) -> list[dict[str, Any]]:
        output = await self._send_daemon_command(self.commands["interfaces"])
        return self._parse_interfaces(output)


class FRRAdapter(_LocalCommandAdapter):
    """FRRouting 适配器（vtysh）。"""

    daemon_cli = "vtysh"
    commands = {
        "routes": "show ip bgp",
        "neighbors": "show ip bgp summary",
        "interfaces": "show interface description",
    }


class BIRDAdapter(_LocalCommandAdapter):
    """BIRD 守护进程适配器（birdc）。"""

    daemon_cli = "birdc"
    commands = {
        "routes": "show route protocol bgp",
        "neighbors": "show protocols all",
        "interfaces": "show interfaces",
    }


class OpenBGPDAdapter(_LocalCommandAdapter):
    """OpenBGPD 适配器（bgpctl）。"""

    daemon_cli = "bgpctl"
    commands = {
        "routes": "show rib",
        "neighbors": "show neighbor",
        "interfaces": "show interfaces",
    }


# ──────────────────────────────────────────────
# 厂商映射
# ──────────────────────────────────────────────


_VENDOR_ADAPTERS: dict[str, type[DeviceAdapterBase]] = {
    "cisco": CiscoAdapter,
    "juniper": JuniperAdapter,
    "huawei": HuaweiAdapter,
    "h3c": H3CAdapter,
    "arista": AristaAdapter,
    "nokia": NokiaAdapter,
    "frr": FRRAdapter,
    "bird": BIRDAdapter,
    "openbgpd": OpenBGPDAdapter,
}


class DeviceAdapterFactory:
    """设备适配器工厂。"""

    @staticmethod
    def create(vendor: str, config: dict[str, Any]) -> DeviceAdapterBase:
        """创建设备适配器实例。

        Args:
            vendor: 设备厂商名称（小写）
            config: 设备配置字典

        Returns:
            设备适配器实例

        Raises:
            ValueError: 不支持的厂商
        """
        vendor_lower = vendor.lower()
        adapter_class = _VENDOR_ADAPTERS.get(vendor_lower)
        if adapter_class is None:
            raise ValueError(
                f"不支持的设备厂商: {vendor}，支持的厂商: {list(_VENDOR_ADAPTERS.keys())}"
            )
        logger.info("创建设备适配器", vendor=vendor_lower, endpoint=config.get("endpoint"))
        return adapter_class(config)

    @staticmethod
    def supported_vendors() -> list[str]:
        """获取支持的厂商列表。"""
        return list(_VENDOR_ADAPTERS.keys())


async def test_device_connection(
    vendor: str,
    config: dict[str, Any],
) -> dict[str, Any]:
    """测试设备连接。

    创建适配器并尝试连接，返回连接测试结果。
    """
    try:
        adapter = DeviceAdapterFactory.create(vendor, config)
        success = await adapter.connect()
        if success:
            try:
                neighbors = await adapter.get_bgp_neighbors()
                message = f"连接成功，获取到 {len(neighbors)} 个 BGP 邻居"
            except Exception as e:
                message = f"连接成功，但获取数据失败: {e}"
            await adapter.disconnect()
            return {
                "success": True,
                "message": message,
                "vendor": vendor,
                "endpoint": config.get("endpoint"),
            }
        else:
            return {
                "success": False,
                "message": "连接失败",
                "vendor": vendor,
                "endpoint": config.get("endpoint"),
            }
    except ValueError as e:
        return {
            "success": False,
            "message": str(e),
            "vendor": vendor,
            "endpoint": config.get("endpoint"),
        }
    except Exception as e:
        return {
            "success": False,
            "message": f"连接异常: {e}",
            "vendor": vendor,
            "endpoint": config.get("endpoint"),
        }


__all__ = [
    "DeviceAdapterBase",
    "DeviceAdapterFactory",
    "test_device_connection",
]
