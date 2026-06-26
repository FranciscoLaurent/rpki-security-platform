"""GeoIP 地理定位服务（MaxMind GeoLite2）。

将 IP/ASN 映射到地理位置，用于前端地图可视化（告警来源、BGP 公告地理分布）。

数据源：MaxMind GeoLite2 City/ASN 数据库（需下载放入配置目录）。
未配置数据库时降级返回 None，不阻断功能。
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from structlog.stdlib import BoundLogger

from app.core.config import settings
from app.core.logging import get_logger

logger: BoundLogger = get_logger("app.geoip")

# GeoLite2 数据库路径（从 settings 读，默认 data/geoip/）
_GEOIP_CITY_PATH = Path(getattr(settings, "GEOIP_CITY_DB", "data/geoip/GeoLite2-City.mmdb"))
_GEOIP_ASN_PATH = Path(getattr(settings, "GEOIP_ASN_DB", "data/geoip/GeoLite2-ASN.mmdb"))

_reader_city: Any = None
_reader_asn: Any = None
_loaded = False


def _load_readers() -> None:
    """延迟加载 GeoIP 数据库（geoip2 库）。"""
    global _loaded, _reader_city, _reader_asn
    if _loaded:
        return
    _loaded = True
    try:
        import geoip2.database  # type: ignore[import-untyped]

        if _GEOIP_CITY_PATH.exists():
            _reader_city = geoip2.database.Reader(str(_GEOIP_CITY_PATH))
        if _GEOIP_ASN_PATH.exists():
            _reader_asn = geoip2.database.Reader(str(_GEOIP_ASN_PATH))
        if _reader_city is None and _reader_asn is None:
            logger.info("GeoIP 数据库未配置，地理定位降级（返回 None）")
    except ImportError:
        logger.info("geoip2 未安装，GeoIP 功能不可用")
    except Exception as e:
        logger.warning("GeoIP 数据库加载失败", error=str(e))


@dataclass
class GeoLocation:
    """地理位置信息。"""

    ip: str
    country: str | None = None
    country_code: str | None = None
    city: str | None = None
    latitude: float | None = None
    longitude: float | None = None
    asn: int | None = None
    asn_org: str | None = None


def lookup_ip(ip: str) -> GeoLocation:
    """查询 IP 的地理位置与 ASN。

    Args:
        ip: IP 地址

    Returns:
        GeoLocation（无数据时字段为 None）
    """
    _load_readers()
    loc = GeoLocation(ip=ip)

    if _reader_city is not None:
        try:
            resp = _reader_city.city(ip)
            loc.country = resp.country.name
            loc.country_code = resp.country.iso_code
            loc.city = resp.city.name
            loc.latitude = resp.location.latitude
            loc.longitude = resp.location.longitude
        except Exception:
            pass

    if _reader_asn is not None:
        try:
            resp = _reader_asn.asn(ip)
            loc.asn = resp.autonomous_system_number
            loc.asn_org = resp.autonomous_system_organization
        except Exception:
            pass

    return loc


async def lookup_ips(ips: list[str]) -> list[GeoLocation]:
    """批量查询 IP 地理位置（在线程池执行避免阻塞）。"""
    import asyncio

    return await asyncio.to_thread(lambda: [lookup_ip(ip) for ip in ips])


__all__ = ["GeoLocation", "lookup_ip", "lookup_ips"]
