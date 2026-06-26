"""RPKI 同步定时任务注册。

在应用启动时通过 APScheduler 注册两类任务：

1. **TAL 初始化**（启动即执行一次）：若数据库无 TAL 记录，从 5 个 RIR 官方
   地址下载并初始化，创建对应的 RPKIRepository。
2. **全量仓库同步**（每 30 分钟）：遍历所有 active 仓库，调用
   :func:`rpki_sync_service.sync_repository` 执行 RRDP/rsync 同步。

分布式锁由 :mod:`app.core.scheduler` 的 ``add_interval_job`` 自动包装，
保证多副本只有一个执行同步。
"""

from __future__ import annotations

from sqlalchemy import select

from app.core.database import async_session_factory
from app.core.logging import get_logger
from app.core.scheduler import add_interval_job
from app.models.rpki import TAL, RPKIRepository
from app.schemas.rpki import TALCreate
from app.services.rpki_sync_service import init_tal, sync_repository
from app.services.tal_downloader import TALDownloader

logger = get_logger("app.rpki_sync_jobs")

# 全量同步间隔（分钟）
_SYNC_INTERVAL_MINUTES = 30


async def bootstrap_tals() -> None:
    """启动时检查并初始化 TAL。

    若数据库已有 TAL 记录则跳过；否则从 5 个 RIR 下载 TAL 并创建仓库记录。
    幂等：重复调用不会重复创建。
    """
    async with async_session_factory() as db:
        stmt = select(TAL).limit(1)
        result = await db.execute(stmt)
        if result.scalar_one_or_none() is not None:
            logger.debug("TAL 已存在，跳过初始化")
            return

        logger.info("数据库无 TAL，开始从 RIR 下载初始化")
        downloader = TALDownloader()
        try:
            tals = await downloader.download_all_tals()
        except Exception as e:
            logger.error("TAL 批量下载失败", error=str(e), exc_info=True)
            return

        success = 0
        for info in tals:
            try:
                await init_tal(
                    db,
                    TALCreate(
                        name=info.name,
                        uri=info.rrdp_uri,
                        rsync_uri=info.rsync_uri,
                        raw_tal=info.raw_tal,
                    ),
                )
                success += 1
            except Exception as e:
                logger.warning("TAL 初始化失败", name=info.name, error=str(e))
        logger.info("TAL 初始化完成", success=success, total=len(tals))


async def sync_all_repositories_job() -> None:
    """定时全量同步任务：遍历所有 active 仓库执行同步。

    单个仓库同步失败不影响其他仓库。具体同步逻辑（RRDP delta/snapshot、
    rsync 回退、CMS 验签）见 :mod:`rpki_sync_service`。
    """
    async with async_session_factory() as db:
        stmt = select(RPKIRepository).where(RPKIRepository.status == "active")
        result = await db.execute(stmt)
        repositories = list(result.scalars().all())

        success = 0
        failed = 0
        for repo in repositories:
            try:
                await sync_repository(db, repo.id)
                success += 1
            except Exception as e:
                failed += 1
                logger.warning(
                    "仓库同步失败",
                    repository_id=repo.id,
                    uri=repo.uri,
                    error=str(e),
                )
        logger.info(
            "定时仓库同步完成",
            total=len(repositories),
            success=success,
            failed=failed,
        )


def register_rpki_sync_jobs() -> None:
    """注册 RPKI 同步相关定时任务。

    在 lifespan 调度器启动后调用。
    """
    # 全量同步：每 30 分钟
    add_interval_job(
        sync_all_repositories_job,
        "rpki-sync-all-repositories",
        minutes=_SYNC_INTERVAL_MINUTES,
        lock_ttl=_SYNC_INTERVAL_MINUTES * 60,
    )
    logger.info(
        "RPKI 同步任务已注册",
        sync_interval_minutes=_SYNC_INTERVAL_MINUTES,
    )


__all__ = [
    "bootstrap_tals",
    "register_rpki_sync_jobs",
    "sync_all_repositories_job",
]
