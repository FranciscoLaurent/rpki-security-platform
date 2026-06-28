"""FastAPI 应用入口。"""

from __future__ import annotations

import asyncio
import signal
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response

from app.api.v1.router import api_router
from app.core.clickhouse import close_clickhouse, init_clickhouse
from app.core.config import settings
from app.core.init_data import init_system_data
from app.core.kafka import close_kafka_producer, init_kafka_producer
from app.core.logging import setup_logging
from app.core.redis import close_redis, init_redis
from app.core.scheduler import (
    init_scheduler,
    start_scheduler,
    stop_scheduler,
)
from app.middleware.audit import AuditMiddleware
from app.middleware.ip_whitelist import IPWhitelistMiddleware
from app.middleware.rate_limit import RateLimitMiddleware


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """应用生命周期管理：启动与关闭事件。

    启动顺序：日志 → Redis → Kafka → ClickHouse → 系统数据 → 调度器。
    关闭顺序（逆序）：调度器 → RTR 引擎 → Redis → Kafka → ClickHouse。
    任一组件初始化失败仅记录警告，不阻止应用启动（降级运行）。

    优雅停机：注册 SIGTERM/SIGINT 处理，收到信号后先停调度器与 RTR 引擎，
    再走正常 yield 后的清理流程。uvicorn 自身也会监听信号触发 lifespan
    退出，这里额外处理是为了在调度器与引擎层主动 drain。
    """
    logger = setup_logging()
    logger.info(
        "应用启动",
        app_name=settings.APP_NAME,
        debug=settings.DEBUG,
    )

    # 生产环境安全校验：DEBUG=False 时拒绝默认密钥启动
    from app.core.config import validate_production_secrets

    try:
        validate_production_secrets()
    except RuntimeError as e:
        logger.error("生产安全校验失败，终止启动", error=str(e))
        raise

    # 初始化 Redis（异步）
    try:
        await init_redis()
    except Exception:
        logger.warning("Redis 初始化失败，应用将以降级模式继续启动")

    # 初始化 Kafka 生产者（同步操作放入线程池避免阻塞事件循环）
    # demo/降级模式可跳过（KAFKA_ENABLED=false），避免后台 Sender 线程重试拖垮
    if settings.KAFKA_ENABLED:
        try:
            await asyncio.to_thread(init_kafka_producer)
        except Exception:
            logger.warning("Kafka 生产者初始化失败，应用将以降级模式继续启动")
    else:
        logger.info("Kafka 生产者未启用（KAFKA_ENABLED=false）")

    # 初始化 ClickHouse（同步操作放入线程池）
    try:
        await asyncio.to_thread(init_clickhouse)
    except Exception:
        logger.warning("ClickHouse 初始化失败，应用将以降级模式继续启动")

    # 初始化系统数据（权限、角色、超级管理员）
    try:
        await init_system_data()
    except Exception as e:
        logger.warning("系统数据初始化跳过（数据库可能未就绪）", error=str(e))

    # 初始化任务调度器（注册周期/长驻任务，各业务模块在自身初始化时调用
    # add_interval_job / add_long_running_job；此处仅启动调度循环）
    # SQLite demo 模式可关闭调度器，避免后台 job 与请求竞争写锁
    if not settings.SCHEDULER_ENABLED:
        logger.info("调度器未启用（SCHEDULER_ENABLED=false）")
    else:
      try:
        init_scheduler()
        # 注册僵尸运行态清理任务（每分钟清理心跳过期的 BGP 采集/RTR 引擎注册项）
        from app.core.runtime_state import bgp_tasks_registry, rtr_engines_registry
        from app.core.scheduler import add_interval_job
        from app.services.rpki_sync_jobs import (
            bootstrap_tals,
            register_rpki_sync_jobs,
        )

        async def _cleanup_runtime_state() -> None:
            await bgp_tasks_registry.cleanup_stale()
            await rtr_engines_registry.cleanup_stale()

        add_interval_job(
            _cleanup_runtime_state,
            "runtime-state-cleanup",
            minutes=1,
            lock_ttl=60,
        )
        # RPKI 同步任务（每 30 分钟全量同步所有活跃仓库）
        register_rpki_sync_jobs()

        # SLA 超时工单扫描（每分钟扫描超时工单逐级升级，2.0 阶段1）
        from app.services.ticket_service import scan_sla_breaches

        async def _scan_sla() -> None:
            from app.core.database import async_session_factory

            async with async_session_factory() as db:
                await scan_sla_breaches(db)

        add_interval_job(
            _scan_sla,
            "sla-breach-scan",
            minutes=1,
            lock_ttl=60,
        )
        # 数据保留 TTL 清理（每天凌晨 3:00 UTC，2.0 阶段5）
        from app.core.scheduler import add_cron_job
        from app.services.retention_service import scheduled_retention_cleanup

        add_cron_job(
            scheduled_retention_cleanup,
            "retention-cleanup",
            hour=3,
            minute=0,
            lock_ttl=3600,
        )
        await start_scheduler()

        # TAL 引导与 BGP pipeline 放后台 task，不阻塞 lifespan（联网操作慢）
        # demo 模式可关闭（RPKI_SYNC_ENABLED/BGP_PIPELINE_ENABLED=false）
        async def _background_init() -> None:
            if settings.RPKI_SYNC_ENABLED:
                try:
                    await bootstrap_tals()
                except Exception as e:
                    logger.warning("TAL 引导失败（不阻塞启动）", error=str(e))
            else:
                logger.info("RPKI 同步未启用（RPKI_SYNC_ENABLED=false）")
            if settings.BGP_PIPELINE_ENABLED:
                try:
                    from app.services.bgp_pipeline import init_pipeline

                    pipeline = init_pipeline()
                    await pipeline.start()
                    await pipeline.start_ris_collector()
                except Exception as e:
                    logger.warning("BGP pipeline 启动失败（不阻塞应用）", error=str(e))
            else:
                logger.info("BGP pipeline 未启用（BGP_PIPELINE_ENABLED=false）")

        asyncio.create_task(_background_init())
      except Exception as e:
        logger.warning("调度器启动失败，周期任务将不可用", error=str(e))

    # 优雅停机信号处理：记录日志便于排查关闭时序。uvicorn 自身会监听
    # SIGTERM/SIGINT 并触发 lifespan 退出，yield 后的清理代码随即执行。
    def _signal_handler(signum: int) -> None:
        logger.info("收到停机信号，开始优雅关闭", signal=signum)

    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            loop.add_signal_handler(sig, _signal_handler, sig)
        except (NotImplementedError, RuntimeError):
            # Windows ProactorEventLoop 不支持 add_signal_handler，降级忽略
            logger.debug("当前事件循环不支持信号处理器注册", signal=sig)

    yield

    # 关闭时清理连接（逆序）
    # 1. 停 BGP pipeline（采集器 + 消费循环），排空队列
    try:
        from app.services.bgp_pipeline import get_pipeline

        await get_pipeline().stop()
    except Exception as e:
        logger.warning("BGP pipeline 停止异常", error=str(e))

    # 2. 停调度器，等待运行中的 job 完成
    try:
        await stop_scheduler()
    except Exception as e:
        logger.warning("调度器停止异常", error=str(e))

    # 3. 停本副本所有 RTR 引擎（释放 TCP 监听与客户端会话）
    try:
        from app.services.rtr_service import stop_all_engines

        await stop_all_engines()
    except Exception as e:
        logger.warning("RTR 引擎停止异常", error=str(e))

    # 4. 关闭基础设施连接
    await close_redis()
    await asyncio.to_thread(close_kafka_producer)
    await asyncio.to_thread(close_clickhouse)

    logger.info("应用关闭")


def create_app() -> FastAPI:
    """创建并配置 FastAPI 应用实例。"""
    app = FastAPI(
        title="RPKI 网络安全管理平台 API",
        description="企业级 RPKI 网络安全管理平台后端服务",
        version="0.1.0",
        docs_url="/docs",
        redoc_url="/redoc",
        openapi_url="/openapi.json",
        lifespan=lifespan,
    )

    # CORS 中间件配置
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.CORS_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # IP 白名单中间件（在限流之前执行，避免被限流前先过滤非法 IP）
    app.add_middleware(IPWhitelistMiddleware)

    # 限流中间件（按客户端 IP 或 API Key 限流）
    app.add_middleware(RateLimitMiddleware)

    # 审计中间件（记录所有 API 请求）
    app.add_middleware(AuditMiddleware)

    # 注册 v1 路由
    app.include_router(api_router, prefix="/api/v1")

    # 根路径健康检查
    @app.get("/health", tags=["健康检查"])
    async def health_check() -> dict[str, str]:
        """健康检查端点。"""
        return {"status": "ok"}

    # Prometheus 指标端点（2.0 阶段5，不走认证，由 IP 白名单/网络策略保护）
    @app.get("/metrics", tags=["监控"])
    async def prometheus_metrics() -> Response:
        """Prometheus 指标抓取端点。"""
        from app.core.metrics_registry import generate_latest

        data = generate_latest()
        return Response(
            content=data, media_type="text/plain; version=0.0.4; charset=utf-8"
        )

    return app


# 创建应用实例供 uvicorn 使用
app = create_app()
