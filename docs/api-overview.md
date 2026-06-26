# API 概览

平台后端提供 RESTful API，所有接口前缀 `/api/v1`，交互式文档在开发模式访问 `http://localhost:8000/docs`（Swagger）或 `/redoc`。

## 认证

- **JWT**（OAuth2 密码流）：`POST /api/v1/auth/login` 用用户名密码换取 access_token，后续请求头 `Authorization: Bearer <token>`
- **API Key**：管理后台生成，请求头 `X-API-Key: <key>`
- 统一入口 `get_current_principal` 优先 JWT，其次 API Key

## 接口分组

| 分组 | 前缀 | 说明 |
|---|---|---|
| 认证 | `/auth` | 登录、刷新令牌、当前用户信息、登出 |
| 用户管理 | `/users` | 用户 CRUD（超管） |
| 租户管理 | `/tenants` | 多租户与成员管理 |
| IP 前缀 | `/prefixes` | 前缀资产 CRUD、批量导入、关系视图 |
| ASN 管理 | `/asns` | ASN 元信息与关系标签 |
| BGP 邻居 | `/bgp-peers` | BGP 邻居配置 |
| 资产管理 | `/assets` | 资产一致性检查 |
| RPKI 管理 | `/rpki` | TAL、仓库、VRP、同步状态 |
| ROA 生命周期 | `/roas` | ROA CRUD、覆盖率、缺失、冲突 |
| ROA 变更 | `/roa-changes` | 变更请求、审批、执行、回滚 |
| ROA 审批规则 | `/roa-approval-rules` | 审批规则配置 |
| BGP 监测 | `/bgp` | BGP 公告/撤路查询、数据源管理 |
| 路由安全检测 | `/detection` | 检测规则、检测结果 |
| 良性冲突 | `/benign-conflicts` | 良性冲突识别结果 |
| 维护窗口 | `/maintenance-windows` | 维护窗口配置 |
| 清洗授权 | `/scrubber-authorizations` | DDoS 清洗授权 |
| Anycast 节点 | `/anycast-nodes` | Anycast 节点配置 |
| ROV 策略模拟 | `/rov` | ROV 策略仿真 |
| RPKI-RTR 服务 | `/rtr` | RTR 服务实例管理、VRP 推送 |
| 设备配置 | `/device-configs` | 设备配置模板 |
| 驾驶舱 | `/dashboard` | 概览指标、详情下钻 |
| 取证处置 | `/forensics` | 取证记录、处置动作 |
| 外部集成 | `/integrations` | SIEM/NMS/IPAM/通知通道配置 |
| API Key | `/api-keys` | API Key 生成与管理 |
| 统一验证 | `/validate` | BGP 公告 RPKI 验证入口 |
| 审计日志 | `/audit-logs` | 操作审计查询 |

## 常用接口示例

```bash
# 登录
curl -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "username=admin&password=admin123"

# 验证 BGP 公告的 RPKI 状态
curl http://localhost:8000/api/v1/validate \
  -H "Authorization: Bearer <token>" \
  -H "Content-Type: application/json" \
  -d '{"prefix":"1.1.1.0/24","origin_as":13335}'

# 获取驾驶舱概览
curl http://localhost:8000/api/v1/dashboard/overview \
  -H "Authorization: Bearer <token>"
```

## 权限码

接口按 RBAC 权限码控制，常见权限码格式 `<资源>:<动作>`，如 `user:read`、`roa:write`、`rtr:manage`。完整权限码定义见 `backend/app/core/rbac.py`。超管（`is_superuser=True`）拥有全部权限。
