<div align="center">

# RPKI 网络安全管理平台

**企业级 RPKI（资源公钥基础设施）BGP 路由安全监测与 ROA 管理平台**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-18-61DAFB.svg)](https://react.dev/)
[![Backend CI](https://github.com/FranciscoLaurent/rpki-platform/actions/workflows/backend.yml/badge.svg)](https://github.com/FranciscoLaurent/rpki-platform/actions/workflows/backend.yml)
[![Frontend CI](https://github.com/FranciscoLaurent/rpki-platform/actions/workflows/frontend.yml/badge.svg)](https://github.com/FranciscoLaurent/rpki-platform/actions/workflows/frontend.yml)

</div>

[English](README.en.md) | 简体中文

## 项目简介

RPKI 网络安全管理平台用于 **BGP 路由安全监测、ROA 生命周期管理、路由劫持/泄露检测、告警事件处置与多租户资产管控**。平台对接真实 RPKI 仓库（5 个 RIR）与 BGP 数据源（RIPE RIS Live、RouteViews MRT、BMP 协议），端到端实现 **BGP 采集 → RPKI VRP 同步 → 路由验证 → 异常检测 → 告警 → 取证 → ROA 管理** 的安全闭环。

> 已通过真实数据联网验证：RIS Live 实时采集解析、APNIC RRDP 下载 4.7 万个 RPKI 对象、CMS（RFC 6488）签名验签 + VRP 提取全部跑通。

### 与同类工具的差异

多数 RPKI 工具聚焦单一环节（RTR 验证缓存或 BGP 告警），本平台是**全栈一体化**方案：

| 能力 | 本平台 | routinator | BGPAlerter | octoRPKI |
|---|:---:|:---:|:---:|:---:|
| BGP 实时采集（RIS/BMP/MRT） | ✅ | ❌ | ✅ | ❌ |
| RRDP 同步 + CMS 验签 | ✅ | ✅ | ❌ | ✅ |
| 6 类路由安全检测 | ✅ | ❌ | 部分 | ❌ |
| ROA 全生命周期管理 | ✅ | ❌ | ❌ | ❌ |
| RPKI-RTR 服务分发 | ✅ | ✅ | ❌ | ✅ |
| 良性冲突识别（降误报） | ✅ | ❌ | ❌ | ❌ |
| 多租户 + RBAC | ✅ | ❌ | ❌ | ❌ |
| Web 管理 UI | ✅ | ❌ | ❌ | ❌ |
| 取证与事件处置 | ✅ | ❌ | 部分 | ❌ |

## 功能特性

- **RPKI 仓库同步**：RRDP（RFC 8182）notification/snapshot/delta 增量同步，rsync 回退；CMS/X.509（RFC 6488/6487/6486/6485）真实验签；5 RIR TAL 自动引导
- **BGP 数据采集**：RIPE RIS Live WebSocket 实时流（断线指数退避重连 + 背压）、RouteViews MRT 历史回放（mrtparse）、BMP 协议（RFC 7854）服务器接收邻居更新
- **路由安全检测**：6 类检测器——源 AS 劫持、子前缀劫持、MOAS、路由泄露、路径异常、RPKI Invalid 传播，含风险评分
- **良性冲突识别**：DDoS 清洗、Anycast、维护窗口、客户误配、数据源延迟、资源转移，减少误报
- **ROA 全生命周期**：创建/审批/执行/回滚，变更影响评估，VRP 生成与 RPKI-RTR（RFC 8210）分发
- **告警与取证**：Kafka 事件流 + Webhook/Syslog 推送，告警去重聚合，取证证据链
- **多租户与 RBAC**：JWT + API Key 双认证，细粒度权限码，租户数据隔离
- **生产级运维**：APScheduler 分布式锁调度、Redis 跨副本运行态、结构化日志、Docker Compose / Kubernetes 部署

### 2.0 新增（企业/运营商运维场景）

- **告警处置闭环**：Playbook 自动响应引擎（高危动作审批兜底）、工单系统、SLA 时限与超时逐级升级
- **ROA 下发 CA 集成**：对接 NLnetLabs Krill REST API，ROA 变更真实下发到 RPKI CA（双写 + 失败回滚）
- **网络设备直连采集**：9 厂商适配器（Cisco/Juniper/Huawei/H3C/Arista/Nokia + FRR/BIRD/OpenBGPD）netmiko SSH CLI
- **企业 SSO**：OIDC（authlib 授权码流程）+ LDAP（ldap3 绑定认证），首次登录自动建用户
- **通知真实化**：SMTP 邮件（aiosmtplib）、钉钉/企业微信 markdown webhook
- **实时推送**：SSE 事件流（Redis pub/sub 跨副本广播）+ 全局告警通知
- **深度可视化**：AS 拓扑图（reactflow）、告警地理分布地图（ECharts geo + MaxMind GeoLite2）
- **可观测性**：Prometheus /metrics + 指标埋点、数据保留 TTL 自动清理
- **前端体验**：暗色主题、中英文 i18n、401 静默刷新、错误边界

## 架构

```mermaid
flowchart LR
    subgraph 数据源
        RIS[RIPE RIS Live WS]
        RV[RouteViews MRT]
        BMP[BMP 邻居]
    end
    subgraph RPKI
        RRDP[RRDP/rsync 同步]
        CMS[CMS 验签 RFC 6488]
        VRP[VRP 生成]
    end
    subgraph 平台核心
        PIPE[BGP Pipeline]
        CH[(ClickHouse)]
        KF[(Kafka)]
        DET{6 类检测器}
        ALERT[告警服务]
        RTR[RPKI-RTR 服务]
    end
    RIS --> PIPE
    RV --> PIPE
    BMP --> PIPE
    PIPE --> CH
    PIPE --> KF
    RRDP --> CMS --> VRP
    VRP --> RTR
    KF --> DET --> KF
    KF --> ALERT --> WH[Webhook/Syslog]
```

## 技术栈

| 层 | 技术 |
|---|---|
| 后端 | Python 3.11 · FastAPI · SQLAlchemy 2.0 (async) · Alembic · Pydantic v2 · structlog |
| 前端 | React 18 · TypeScript · Vite · Ant Design 5 · React Query · Zustand |
| 存储 | PostgreSQL 16（主库）· Redis 7（缓存/限流/运行态）· Kafka（事件流）· ClickHouse（BGP 时序） |
| 基础设施 | Docker Compose · Kubernetes · GitHub Actions CI |

## 快速开始

### 环境要求

- Python 3.11+ · Node.js 18+ · Docker 与 docker-compose

### 1. 启动基础设施

```bash
# 在 deploy/ 下创建 .env，设置 POSTGRES_PASSWORD
make up          # 启动 PostgreSQL / Redis / Kafka / ClickHouse
```

### 2. 后端

```bash
cd backend && pip install -e ".[dev]"
make migrate             # alembic upgrade head
make dev-backend         # uvicorn app.main:app --reload --port 8000
```

启动后自动：引导 5 RIR TAL → 每 30 分钟 RRDP 同步 → RIS Live 实时采集。访问 http://localhost:8000/docs 查看 API。

### 3. 前端

```bash
cd frontend && npm install
npm run dev              # http://localhost:5173
```

### 4. Kafka 消费者（可选，多副本）

```bash
cd backend && python -m app.workers.kafka_worker --group all
```

## 联网验证脚本

无需本地基础设施即可验证核心链路：

```bash
cd backend
# RIS Live 实时 BGP 采集验证
python -m app.scripts.ris_live_livecheck --prefix 1.1.1.0/24 --max 10
# RRDP + CMS 验签验证（真实 APNIC 仓库）
python -m app.scripts.rrdp_cms_livecheck --max 20
# 端到端冒烟测试
python -m app.scripts.e2e_smoke_test
```

## 项目结构

```
RPKI_software/
├── backend/          后端（FastAPI）
│   ├── app/
│   │   ├── api/          路由层 + 依赖注入
│   │   ├── core/         基础设施：scheduler / runtime_state / cms_validator /
│   │   │                 rrdp / kafka / rtr / security / config
│   │   ├── services/     业务服务（detection / bgp_pipeline / consumers / rpki_sync...）
│   │   ├── workers/      Kafka 消费者独立进程
│   │   └── scripts/      联网验证脚本
│   └── tests/
├── frontend/         前端（React + Vite）
├── deploy/           docker-compose / k8s / observability
├── docs/             部署与运维指南
└── scripts/          部署与备份脚本
```

详细架构与开发约定见 [CLAUDE.md](CLAUDE.md)。

## 文档

- [部署指南](docs/deployment-guide.md)
- [运维指南](docs/operations-guide.md)
- [功能特性](docs/features.md)
- [开发约定](CLAUDE.md)

## 贡献

欢迎贡献！请阅读 [贡献指南](CONTRIBUTING.md) 了解开发环境搭建、提交规范与 PR 流程。报告漏洞请通过 [GitHub Issues](../../issues)，安全漏洞请按 [SECURITY.md](SECURITY.md) 私密报告。

## 行为准则

参与本项目的所有贡献者需遵守 [行为准则](CODE_OF_CONDUCT.md)。

## 许可证

本项目基于 [Apache License 2.0](LICENSE) 开源。Copyright 2026 RPKI Platform Contributors。
