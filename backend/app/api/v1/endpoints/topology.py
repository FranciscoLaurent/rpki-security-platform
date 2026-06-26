"""AS 拓扑与地理可视化 API 端点。

提供 AS 关系拓扑图数据（节点=AS，边=AS_PATH 邻接）与告警地理分布数据，
供前端 reactflow 拓扑图与 echarts-gl 地图渲染。
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import require_permissions
from app.core.database import get_db
from app.models.detection import Alert
from app.services.geoip_service import lookup_ip, lookup_ips

router = APIRouter()

TOPOLOGY_READ = "topology:read"


@router.get("/as-topology")
async def get_as_topology(
    limit: int = Query(100, ge=1, le=1000, description="最近告警数"),
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(TOPOLOGY_READ)),
) -> dict[str, Any]:
    """AS 拓扑图数据：从最近告警的 as_path 构建 AS 节点与邻接边。

    返回 ``{"nodes": [{"id","asn","label","alert_count"}], "edges": [{"source","target","weight"}]}``
    """
    stmt = (
        select(Alert)
        .where(Alert.as_path.is_not(None))
        .order_by(Alert.created_at.desc())
        .limit(limit)
    )
    result = await db.execute(stmt)
    alerts = list(result.scalars().all())

    nodes: dict[int, dict[str, Any]] = {}
    edges: dict[tuple[int, int], int] = {}

    for alert in alerts:
        as_path = alert.as_path or []
        # 统计每个 AS 的告警数
        for asn in as_path:
            if asn not in nodes:
                nodes[asn] = {"id": f"AS{asn}", "asn": asn, "label": f"AS{asn}", "alert_count": 0}
            nodes[asn]["alert_count"] += 1
        # 构建邻接边（AS_PATH 相邻 AS）
        for i in range(len(as_path) - 1):
            a, b = as_path[i], as_path[i + 1]
            key = (a, b) if a < b else (b, a)
            edges[key] = edges.get(key, 0) + 1

    return {
        "nodes": list(nodes.values()),
        "edges": [
            {"source": f"AS{a}", "target": f"AS{b}", "weight": w}
            for (a, b), w in edges.items()
        ],
    }


@router.get("/geo-alerts")
async def get_geo_alerts(
    limit: int = Query(100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
    _: object = Depends(require_permissions(TOPOLOGY_READ)),
) -> dict[str, Any]:
    """告警地理分布数据：取最近告警的观察点/前缀 IP 做 GeoIP 定位。

    返回 ``{"points": [{"ip","lat","lng","country","alert_type","severity"}]}``
    """
    stmt = (
        select(Alert)
        .order_by(Alert.created_at.desc())
        .limit(limit)
    )
    result = await db.execute(stmt)
    alerts = list(result.scalars().all())

    # 取每个告警前缀的网络地址做 GeoIP（粗略定位）
    ips = []
    for alert in alerts:
        prefix = alert.prefix or ""
        ip = prefix.split("/")[0] if "/" in prefix else prefix
        if ip:
            ips.append(ip)

    locations = await lookup_ips(ips) if ips else []

    points: list[dict[str, Any]] = []
    for alert, loc in zip(alerts, locations, strict=False):
        if loc.latitude is not None and loc.longitude is not None:
            points.append(
                {
                    "ip": loc.ip,
                    "lat": loc.latitude,
                    "lng": loc.longitude,
                    "country": loc.country,
                    "country_code": loc.country_code,
                    "city": loc.city,
                    "alert_type": alert.alert_type,
                    "severity": alert.severity,
                    "title": alert.title,
                }
            )

    return {"points": points, "total": len(points)}


@router.get("/geo-lookup/{ip}")
async def geo_lookup(
    ip: str,
    _: object = Depends(require_permissions(TOPOLOGY_READ)),
) -> dict[str, Any]:
    """查询单个 IP 的地理位置。"""
    loc = lookup_ip(ip)
    return {
        "ip": loc.ip,
        "country": loc.country,
        "country_code": loc.country_code,
        "city": loc.city,
        "latitude": loc.latitude,
        "longitude": loc.longitude,
        "asn": loc.asn,
        "asn_org": loc.asn_org,
    }
