# 变更日志

本项目所有重要变更记录于此文件。

格式基于 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [Unreleased]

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
