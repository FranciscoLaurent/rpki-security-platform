# 功能特性

RPKI 网络安全管理平台的核心功能模块。本文档为公开版功能说明，供用户与贡献者快速了解平台能力。

## 1. RPKI 仓库同步与验签

- **5 RIR TAL 自动引导**：APNIC / RIPE / ARIN / LACNIC / AFRINIC 信任锚自动下载与初始化
- **RRDP 同步**（RFC 8182）：notification → snapshot/delta 增量决策，session_id/serial 持久化，连续 delta 失败回退 snapshot 全量重建
- **rsync 回退**：RRDP 连续失败 3 次降级 rsync（LACNIC 等无标准 RRDP 的仓库默认走 rsync）
- **CMS 验签**（RFC 6488/6487/6486/6485）：ROA / Manifest 签名验证、资源证书 RFC 3779 IP/AS 扩展解析、CRL 撤销校验、资源覆盖校验
- **VRP 生成**：从已验证 ROA 生成 VRP（Validated ROA Payload），供 RPKI-RTR 分发与 BGP 验证

## 2. BGP 数据采集

- **RIPE RIS Live**：WebSocket 实时订阅 BGP UPDATE，断线指数退避重连（1/2/4/8/16/30s），队列背压防慢消费拖垮
- **RouteViews MRT**：周期拉取 RIB/UPDATE 文件，mrtparse 解析（TABLE_DUMP_V2 + BGP4MP），批量落 ClickHouse
- **BMP 协议**（RFC 7854）：TCP 服务器接收网络设备 BMP 消息流，peer-up/down/route-monitoring 解析，连接数限制

## 3. 路由安全检测

6 类检测器，均基于 RPKI 验证状态 + 资产台账 + 历史基线 + 传播范围综合判定：

| 检测器 | 检测内容 |
|---|---|
| 源 AS 劫持 | 非授权 origin AS 宣告受 RPKI 保护前缀 |
| 子前缀劫持 | 更具体前缀被未授权 AS 宣告 |
| MOAS | 多源 AS 宣告（Multiple Origin AS）异常 |
| 路由泄露 | 违反 AS 关系策略的路径传播 |
| 路径异常 | 路径突变、异常中转、黑洞风险 |
| RPKI Invalid 传播 | RPKI Invalid 公告的传播范围监测 |
| 撤路震荡 | 高频撤路/宣告振荡 |

## 4. 良性冲突识别

识别告警的良性成因，降低误报：DDoS 清洗、Anycast、维护窗口、客户误配、数据源延迟、资源转移。

## 5. ROA 生命周期管理

- 创建 → 审批 → 执行 → 回滚 全流程
- 变更影响评估（受影响前缀、AS、流量）
- VRP 重新生成 + RPKI-RTR 推送

## 6. RPKI-RTR 服务

- RFC 8210 PDU 编解码、序列号管理、一致性检查
- 多 RTR 服务实例，VRP 增量更新通知客户端
- 跨副本运行态注册（Redis 启动锁互斥）

## 7. 告警与取证

- Kafka 事件流：bgp-events / alert-events / rpki-events / audit-events
- 通知通道：Webhook / Syslog / Kafka
- 告警去重、聚合、事件归并、风险评分
- 取证证据链记录

## 8. 多租户与权限

- 双认证：JWT（OAuth2 密码流）+ X-API-Key
- RBAC：细粒度权限码（`user:read`、`roa:write` 等），角色绑定
- 多租户：数据按 tenant_id 隔离，超管可跨租户
- 安全：令牌黑名单、登录失败锁定、异常登录检测、字段级加密、密钥轮换

## 9. 运维与部署

- **任务调度**：APScheduler + Redis 分布式锁，多副本不重复执行
- **运行态**：Redis Hash + 心跳 TTL，跨副本可见，僵尸自动清理
- **中间件**：CORS / IP 白名单 / 限流 / 审计
- **部署**：Docker Compose（开发）、Kubernetes（生产，含 HPA/PDB/Canary）、备份脚本
- **日志**：structlog 结构化日志，生产 JSON 格式

## 后续路线

- 可观测性：Prometheus 指标、Grafana 仪表盘、Alertmanager
- 前端增强：RBAC 路由守卫、ECharts 图表、SSE 实时告警
- 供应链安全：镜像签名、External Secrets、Helm Chart
