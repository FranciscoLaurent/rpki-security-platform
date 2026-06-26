"""API v1 路由聚合。"""

from __future__ import annotations

from fastapi import APIRouter

from app.api.v1.endpoints import (
    anycast_nodes,
    api_keys,
    asns,
    assets,
    audit,
    auth,
    benign_conflicts,
    bgp,
    bgp_peers,
    ca_connections,
    dashboard,
    detection,
    device_configs,
    devices,
    forensics,
    health,
    integrations,
    maintenance_windows,
    playbooks,
    prefixes,
    roa_changes,
    roas,
    rov,
    rpki,
    rtr,
    scrubber_authorizations,
    sso,
    streams,
    tenants,
    tickets,
    topology,
    users,
    validate,
)

api_router = APIRouter()

# 注册各业务模块路由
api_router.include_router(health.router, prefix="/health", tags=["健康检查"])
api_router.include_router(auth.router, prefix="/auth", tags=["认证"])
# 2.0 阶段3：企业 SSO（OIDC/LDAP）
api_router.include_router(sso.router, prefix="/auth/sso", tags=["企业 SSO"])
# 2.0 阶段3：网络设备直连采集
api_router.include_router(devices.router, prefix="/devices", tags=["网络设备采集"])
# 2.0 阶段4：实时推送 SSE
api_router.include_router(streams.router, prefix="/streams", tags=["实时事件流 SSE"])
# 2.0 阶段4：深度可视化（AS 拓扑 + GeoIP 地图）
api_router.include_router(topology.router, prefix="/topology", tags=["拓扑与地理可视化"])
api_router.include_router(users.router, prefix="/users", tags=["用户管理"])
api_router.include_router(tenants.router, prefix="/tenants", tags=["租户管理"])
api_router.include_router(audit.router, prefix="/audit-logs", tags=["审计日志"])
api_router.include_router(prefixes.router, prefix="/prefixes", tags=["IP 前缀管理"])
api_router.include_router(asns.router, prefix="/asns", tags=["ASN 管理"])
api_router.include_router(bgp_peers.router, prefix="/bgp-peers", tags=["BGP 邻居管理"])
api_router.include_router(assets.router, prefix="/assets", tags=["资产管理"])
api_router.include_router(rpki.router, prefix="/rpki", tags=["RPKI 管理"])
api_router.include_router(roas.router, prefix="/roas", tags=["ROA 生命周期管理"])
api_router.include_router(roa_changes.changes_router, prefix="/roa-changes", tags=["ROA 变更管理"])
api_router.include_router(
    roa_changes.rules_router, prefix="/roa-approval-rules", tags=["ROA 审批规则"]
)
api_router.include_router(bgp.router, prefix="/bgp", tags=["BGP 监测"])
api_router.include_router(detection.router, prefix="/detection", tags=["路由安全检测"])
api_router.include_router(
    benign_conflicts.router, prefix="/benign-conflicts", tags=["良性冲突识别"]
)
api_router.include_router(
    maintenance_windows.router, prefix="/maintenance-windows", tags=["维护窗口"]
)
api_router.include_router(
    scrubber_authorizations.router, prefix="/scrubber-authorizations", tags=["清洗授权"]
)
api_router.include_router(anycast_nodes.router, prefix="/anycast-nodes", tags=["Anycast 节点"])
api_router.include_router(rov.router, prefix="/rov", tags=["ROV 策略模拟"])
api_router.include_router(rtr.router, prefix="/rtr", tags=["RPKI-RTR 服务"])
api_router.include_router(device_configs.router, prefix="/device-configs", tags=["设备配置模板"])
api_router.include_router(dashboard.router, prefix="/dashboard", tags=["驾驶舱与详情"])
api_router.include_router(forensics.router, prefix="/forensics", tags=["取证与处置"])
api_router.include_router(integrations.router, prefix="/integrations", tags=["外部集成与事件推送"])
api_router.include_router(api_keys.router, prefix="/api-keys", tags=["API Key 管理"])
api_router.include_router(validate.router, prefix="/validate", tags=["统一验证入口"])
# 2.0 阶段1：告警处置闭环
api_router.include_router(playbooks.router, prefix="/playbooks", tags=["Playbook 与 SLA"])
api_router.include_router(tickets.router, prefix="/tickets", tags=["工单与处置"])
# 2.0 阶段2：ROA 下发 CA 集成
api_router.include_router(ca_connections.router, prefix="/ca-connections", tags=["RPKI CA 连接"])
