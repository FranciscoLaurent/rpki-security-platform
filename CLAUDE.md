# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## 项目概览

企业级 RPKI（资源公钥基础设施）网络安全管理平台。用于 BGP 路由安全监测、ROA 生命周期管理、路由劫持/泄露检测、告警事件处置与多租户资产管控。前后端分离 + 容器化部署。

## 技术栈

- **后端**：Python 3.11 + FastAPI + SQLAlchemy 2.0 (async) + Alembic + Pydantic v2 + structlog
- **前端**：React 18 + TypeScript + Vite + Ant Design 5 + React Query + React Router 6 + Zustand
- **存储**：PostgreSQL 16（主库）、Redis 7（缓存/限流/令牌黑名单）、Kafka（事件流）、ClickHouse（BGP 时序数据）
- **基础设施**：Docker Compose（见 `deploy/`）

## 常用命令

所有命令均可通过根目录 `Makefile` 调用，也可直接进入子目录运行。

```bash
# 基础设施（PostgreSQL/Redis/Kafka/ClickHouse）
make up                          # 启动容器（首次需在 deploy/ 设置 POSTGRES_PASSWORD 环境变量）
make down                        # 停止容器
make logs                        # 查看日志

# 后端
cd backend && pip install -e ".[dev]"
make migrate                     # alembic upgrade head
make migrate-create m="消息"     # 生成新迁移
make migrate-rollback            # 回滚一版
make dev-backend                 # uvicorn app.main:app --reload --port 8000
make test-backend                # pytest -v
make lint-backend                # ruff + black --check + mypy
make format-backend              # ruff --fix + black

# 运行单个后端测试
cd backend && pytest tests/test_rbac.py::test_name -v

# Kafka 消费者 worker（独立进程，多副本靠 consumer group rebalance）
cd backend && python -m app.workers.kafka_worker --group all
cd backend && python -m app.workers.kafka_worker --group bgp-detector

# 端到端联网验证脚本（不需本地基础设施）
cd backend && python -m app.scripts.ris_live_livecheck --prefix 1.1.1.0/24 --max 10
cd backend && python -m app.scripts.rrdp_cms_livecheck --rrdp https://rrdp.apnic.net/notification.xml --max 50
cd backend && python -m app.scripts.e2e_smoke_test

# 前端
cd frontend && npm install
npm run dev                      # Vite 开发服务器（5173）
npm run build                    # tsc && vite build
npm run lint                     # ESLint（--max-warnings 0）
npm run typecheck                # tsc --noEmit
npm run format                   # Prettier
```

注意：`backend/README.md` 提到的 `_create_tables.py` 与默认 8001 端口仅用于历史脚本初始化；正式开发以 `alembic upgrade head` 与 8000 端口为准。

## 架构要点

### 后端分层（`backend/app/`）

```
api/v1/endpoints/   路由层（按业务模块拆分 25+ 个 router）
api/deps.py         依赖注入：认证、权限、租户过滤、限流、Kafka/ClickHouse 客户端
services/           业务服务层（每类业务一个 service，部分含子包）
  detection/        路由安全检测器（劫持、MOAS、路由泄露、RPKI 失效、路径异常、撤回）
  benign_conflict/  良性冲突识别（DDoS 清洗、Anycast、维护窗口、客户误配、数据源延迟、资源转移）
  event_channels/   事件推送通道（Kafka / Syslog / Webhook）
  integrations/     外部系统集成（SIEM / NMS / IPAM / 通知）
  *.py              其他领域服务（ROA、RTR、BGP 采集、ROV 仿真、取证、密钥轮换等）
models/             SQLAlchemy ORM 模型
schemas/            Pydantic v2 入参/出参模型
core/               基础设施适配：config / database / redis / kafka / kafka_async / clickhouse
                    scheduler（APScheduler+分布式锁）/ runtime_state（跨副本运行态）
                    cms_validator（RFC 6488 验签）/ rpki_validator / rtr_server / rtr_protocol
                    以及安全（JWT/加密/RBAC/字段加密/密钥轮换/前缀树）等
middleware/         audit / ip_whitelist / rate_limit（执行顺序见 main.py）
services/consumers/ Kafka 消费者（bgp_event / alert / roa_change）
workers/            kafka_worker.py 独立消费者进程入口
scripts/            e2e / RIS Live / RRDP+CMS 联网验证脚本（app.scripts 下）
alembic/versions/   数据库迁移（命名 0001_initial → 0010_api_key_models）
```

### 应用入口与生命周期

`backend/app/main.py` 中 `create_app()` 装配中间件与路由。`lifespan` 异步上下文按序初始化：日志 → Redis → Kafka → ClickHouse → 系统数据（角色/权限/超管）→ 任务调度器（含 TAL 引导、RRDP 同步 job）→ BGP pipeline（RIS Live 采集）。**任一组件失败仅 warning 不阻塞启动**（降级运行）。中间件添加顺序：CORS → IPWhitelist → RateLimit → Audit（FastAPI 中间件按添加逆序执行）。关闭逆序：BGP pipeline → 调度器 → RTR 引擎 → Redis/Kafka/ClickHouse，并注册 SIGTERM/SIGINT 优雅停机（Windows ProactorEventLoop 不支持信号注册时降级）。

### 异步任务与运行态（多副本核心）

- **调度器** `core/scheduler.py`：APScheduler `AsyncIOScheduler` 跑在 FastAPI 事件循环内，无需独立 worker。`add_interval_job` / `add_cron_job` 自动用 Redis `SET NX EX` 包装分布式锁，保证多副本下同一 job 只执行一次；`add_long_running_job` 用于 RIS Live/BMP 等长驻采集。Redis 不可用时降级为单副本语义。
- **运行态注册表** `core/runtime_state.py`：`RuntimeRegistry` 用 Redis Hash + 心跳 TTL + 启动锁替代进程内字典。`bgp_tasks_registry`（BGP 采集任务）与 `rtr_engines_registry`（RTR 引擎）为预定义单例。RTR 引擎对象含 TCP socket 不可序列化，仍由 `rtr_service._running_engines` 进程内字典持有，Redis 仅记录全局可见性与启动锁互斥。僵尸清理 job 每分钟跑 `cleanup_stale`。
- **RPKI 同步 job** `services/rpki_sync_jobs.py`：启动时 `bootstrap_tals`（库内无 TAL 则从 5 RIR 下载）；每 30 分钟 `sync_all_repositories_job` 全量同步。RRDP session_id/serial 暂存 Redis（`rpki:rrdp:state:{repo_id}`），支持增量 delta。

### BGP 数据流水线

`services/bgp_pipeline.py` 编排端到端链路：**采集器 → asyncio.Queue → 批量落 ClickHouse + 发 Kafka `bgp-events`**。

- 采集器（`ripe_ris_collector` WebSocket 长驻 / `routeviews_collector` MRT 周期拉取 / `bmp_collector` TCP 服务器）只解析、入队；pipeline 单消费循环批量提交（500 条或 2 秒）。
- 背压：队列满丢旧消息。多副本下采集器靠 `bgp_tasks_registry.acquire_start_lock` 互斥启动。
- Kafka `bgp-events` → `BGPEventConsumer`（跑 6 类检测器）→ `alert-events` → `AlertConsumer`（落库 + webhook/syslog/kafka 推送）；`rpki-events` → `ROAChangeConsumer`（VRP 重建 + RTR 推送）。

### RPKI 验签与同步

- `core/cms_validator.py`：RFC 6488 CMS、RFC 6487 资源证书、RFC 6486 Manifest、RFC 3779 IP/AS 扩展，用 `cryptography` + `asn1crypto` 真实验签。注意 asn1crypto 的 `.native` 返回名称（如 `signed_data`/`sha256`/`rsassa_pkcs1v15`），`.dotted` 返回 OID，两者都需支持。
- `services/rrdp_client.py`：notification → snapshot/delta 决策 → 对象提取，3 次失败降级 `subprocess rsync`。`fetch_with_fallback` 为统一入口。
- `core/rpki_validator.py` 是对 `cms_validator` 的薄封装，供 `rpki_sync_service` 调用。`validate_object_chain` 做有效期 + CMS 验签 + 资源覆盖 + CRL 撤销校验。

### Kafka 消费者与 worker 进程

- `core/kafka.py`：生产者用 kafka-python（同步，main.py 用 `to_thread` 初始化）；`Topics` 定义 4 个 topic 常量；`BaseConsumer` 为同步 poll+to_thread 基类（保留）。
- `core/kafka_async.py`：`AsyncConsumer` 基于 aiokafka 的异步基类，接口与 `BaseConsumer` 对齐，高吞吐场景用。3 个消费者子类在 `services/consumers/`。
- **独立 worker 进程**：`python -m app.workers.kafka_worker --group {bgp-detector|alert-processor|roa-change-processor|all}`，不依赖 FastAPI 进程，靠 consumer group 自动 rebalance 实现多副本分区消费。

### 认证与多租户

- 双认证：JWT（OAuth2PasswordBearer）优先，其次 `X-API-Key`；`get_current_principal` 为统一入口
- 权限：`require_permission("user:read")` / `require_permissions(...)` 依赖工厂，权限码来自 `core/rbac.py`
- 租户隔离：`get_tenant_filter` 返回当前用户租户 ID（超管返回 None 查全量），`require_tenant_access` 校验跨租户访问
- 令牌黑名单、登录失败锁定、异常登录检测在 `auth_service` 与 `core/security.py`

### 配置

`app/core/config.py` 使用 `pydantic-settings` 从 `.env` 读取，`case_sensitive=False`。列表类配置（CORS_ORIGINS / IP_WHITELIST / PREVIOUS_SECRET_KEYS）支持逗号分隔字符串。`SECRET_KEY` / `DEFAULT_ADMIN_PASSWORD` / `ENCRYPTION_KEY` 等敏感项有开发默认值，**生产必须覆盖**。`get_settings()` 通过 `lru_cache` 提供单例。

### 前端结构（`frontend/src/`）

```
api/         axios client + 各业务模块接口（client.ts 为统一封装）
pages/       按业务域组织（Dashboard / Prefixes / ASNs / Roas / Bgp / Alerts / Settings 等）
components/  Layout 等共享组件
routes/      RequireAuth 路由守卫
stores/      Zustand 全局状态
types/       TypeScript 类型定义
```

`App.tsx` 定义路由树：`/login` 独立无布局；其余路径在 `RequireAuth + Layout` 下；`/` 重定向到 `/dashboard`。

## 代码风格

- 后端：black（line-length 100）+ ruff（E/W/F/I/B/C4/UP/N/SIM，部分 SIM 关闭）+ mypy strict。注释默认中文。函数签名必须带类型注解。
- 前端：ESLint `--max-warnings 0` + Prettier。TypeScript strict。
- 迁移文件在 `alembic/versions/` 下顺序命名，**不在 ruff/black 排除范围之外随意改动**。

## 测试

- 后端：pytest，`asyncio_mode = "auto"`，测试位于 `backend/tests/`，含 `perf/` 性能测试目录
- 前端：`npm run test --if-present`（当前 `package.json` 未配置 test 脚本）
- 通用质量门槛见 `~/.claude/rules/common/testing.md`（80% 覆盖率、AAA 模式）

## 部署

- `deploy/docker-compose.yml`：本地开发，含全部基础设施
- `deploy/docker-compose.prod.yml` + `env.production.example`：生产配置
- `deploy/k8s/`：Kubernetes 清单
- `scripts/deploy/`、`scripts/backup/`：部署与备份脚本
- CI：`.github/workflows/{backend,frontend}.yml`

## 工作约定

- 注释与文档使用中文；面向小白友好（尤其课题相关任务）
- 结论先行，不铺垫背景；模糊需求先给最合理方案再讨论执行
- 长时间运行（>2 分钟）的代码需输出进度信息
- 第一性原理决策，不照搬惯例；约束先行（改代码前先改规范文档）
