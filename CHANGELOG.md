# 变更日志

本项目所有重要变更记录于此文件。

格式基于 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

## [2.0.0] - 2026-06-27

### 阶段1 — 告警处置闭环 + 自动响应 + 工单/SLA
- Playbook 引擎（Python 函数式注册表）：规则匹配→生成 RemediationAction，高危动作默认 pending 待审批，低危直接执行
- 4 个内置处置动作：contact_asn/contact_upstream/adjust_policy/customer_notification
- 工单服务：SLA 时限计算（P0-P4 默认策略）、受理认领、状态流转、超时逐级升级扫描
- 迁移 0011：playbooks/sla_policies/incident_tickets 表 + 默认 SLA 策略
- API：/playbooks（CRUD+SLA）、/tickets（受理/状态/统计/处置执行）

### 阶段2 — ROA 下发 CA 集成(Krill) + 通知真实化
- Krill REST API 客户端：add_roa/revoke_roa/update_roa/list_routes
- ca_dispatcher 统一入口：选 CA→解密 token→调客户端，失败降级 ca_pending
- roa_change_service 接入 CA：本地 DB 写后真实下发 Krill
- 迁移 0012：ca_connections 表 + roa_change_requests 加 CA 字段
- 通知真实化：send_email(SMTP aiosmtplib)、send_enterprise_im(钉钉/企微 webhook)
- API：/ca-connections（CRUD + test-publish）

### 阶段3 — 网络设备直连采集 + 企业 SSO
- 9 厂商设备适配器全真实化（netmiko SSH CLI）：Cisco/Juniper/Huawei/H3C/Arista/Nokia + FRR/BIRD/OpenBGPD
- 企业 SSO：OIDC(authlib 授权码流程)、LDAP(ldap3 绑定认证)，首次登录自动建本地用户
- API：/devices（厂商列表/连接测试/采集 routes/neighbors/interfaces）、/auth/sso（OIDC/LDAP）

### 阶段4 — 实时推送(SSE) + 深度可视化
- SSE 实时事件流（sse-starlette + Redis pub/sub 跨副本广播）：/streams/alerts|bgp|system|all
- alert_consumer 落库后发布实时事件
- AS 拓扑可视化（reactflow）：/topology，从告警 AS_PATH 构建关系图
- 告警地理分布（ECharts geo + MaxMind GeoLite2）：/geo-map
- Layout 全局告警通知（按 severity 弹窗）

### 阶段5 — 可观测性栈 + 前端打磨 + 数据保留 TTL
- Prometheus /metrics 端点 + metrics_registry（BGP/告警/检测/RPKI/RTR/Kafka/CA/API 指标）
- 数据保留 TTL 清理（retention_service，scheduler 每天凌晨清理，dry_run 安全预览）
- 暗色主题（Header 一键切换）+ 中英文 i18n
- 前端 SSE 客户端（指数退避重连）+ realtime store

### 新依赖
aiosmtplib / netmiko / ncclient / authlib / ldap3 / sse-starlette（后端）；
reactflow / react-i18next / i18next（前端）

### 验证
- 后端 211 单元测试全绿
- 前端 typecheck + lint + build 全过


### 新增
- CI 镜像推送至 GHCR（tag 用 git sha，不打 latest）+ trivy 镜像扫描
- 生产环境启动密钥校验（`validate_production_secrets`）

### 变更
- 许可证由 Proprietary 改为 Apache-2.0
- 修正 5 RIR RRDP notification URI（APNIC/RIPE/ARIN/AFRINIC），LACNIC 走 rsync 回退

## [0.1.0] - 2026-06-26

### 新增 - 核心数据闭环（Phase 1）

**运行态与调度**
- `core/runtime_state.py`：跨副本运行态注册表（Redis Hash + 心跳 TTL + 启动锁），替换进程内字典，支持多副本部署
- `core/scheduler.py`：APScheduler `AsyncIOScheduler` + Redis 分布式锁任务调度，周期/长驻任务混合

**RPKI 验签与同步**
- `core/cms_validator.py`：RFC 6488 CMS、RFC 6487 资源证书、RFC 6486 Manifest、RFC 3779 IP/AS 扩展真实验签（cryptography + asn1crypto）
- `services/rrdp_client.py`：RRDP notification/snapshot/delta 增量同步，rsync 回退
- `services/rpki_sync_jobs.py`：5 RIR TAL 自动引导 + 每 30 分钟全量同步 job
- `rpki_sync_service`：接入 RRDP 真实抓取 + CMS 验签 + 资源覆盖/撤销校验

**BGP 数据采集**
- `services/routeviews_collector.py`：MRT 下载 + mrtparse 解析 + ClickHouse 落盘
- `services/ripe_ris_collector.py`：RIS Live WebSocket 长驻 + 指数退避重连 + 队列背压
- `services/bmp_collector.py`：BMP（RFC 7854）TCP 服务器，peer-up/down/route-monitoring 解析
- `services/bgp_pipeline.py`：采集器 → 队列 → 批量落 ClickHouse + Kafka 编排

**Kafka 事件流**
- `core/kafka_async.py`：aiokafka 异步消费者基类
- `services/consumers/`：BGP 事件消费者（串接 6 检测器）、告警消费者（落库 + 推送）、ROA 变更消费者（VRP 重建 + RTR 推送）
- `workers/kafka_worker.py`：独立消费者进程入口，consumer group 自动 rebalance

**验证**
- 联网验证脚本：RIS Live 采集、RRDP + CMS 验签、端到端冒烟
- 真实数据验证通过：RIS Live 解析 10 条 BGP UPDATE、APNIC RRDP 下载 4.7 万对象、13 ROA 验签 + 44 VRP 提取

### 基础
- 已有检测算法（6 类）、VRP/RTR 引擎、ROA 生命周期、RBAC、10 个 Alembic 迁移、ClickHouse DDL、K8s 清单
