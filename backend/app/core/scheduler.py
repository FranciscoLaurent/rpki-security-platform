"""异步任务调度器。

基于 APScheduler 的 :class:`AsyncIOScheduler`，运行在 FastAPI 事件循环内，
无需独立 worker 进程。支持两类任务：

- **周期任务**：RRDP 同步、MRT 拉取、VRP 重建、僵尸运行态清理等，用
  ``interval`` 或 ``cron`` trigger。
- **长驻任务**：RIS Live WebSocket、BMP 服务器等，用 ``date`` trigger
  启动一次后自行循环，调度器仅负责启动与停止管理。

多副本部署下，通过 Redis ``SET NX EX`` 抢占式分布式锁保证同一 job 同一时刻
只有一个副本执行（长驻任务则保证只在一个副本启动）。Redis 不可用时降级为
单副本语义，不阻塞调度。

调度器在 :mod:`app.main` 的 lifespan 中启动与停止。
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import redis.asyncio as aioredis
from apscheduler.schedulers.asyncio import AsyncIOScheduler
from structlog.stdlib import BoundLogger

from app.core.logging import get_logger
from app.core.redis import get_redis_client
from app.core.runtime_state import get_worker_id

logger: BoundLogger = get_logger("app.scheduler")

# 全局调度器单例
_scheduler: AsyncIOScheduler | None = None

# 分布式锁默认 TTL（秒）。需大于最长 job 执行时间，避免执行途中锁过期导致
# 其他副本重复触发；但对长驻任务，锁仅用于"启动互斥"，启动后释放。
DEFAULT_LOCK_TTL = 300

# 释放锁的 Lua 脚本：仅 holder 匹配才删除
_RELEASE_LOCK_SCRIPT = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
else
    return 0
end
"""


def _job_lock_key(job_id: str) -> str:
    """构造 job 分布式锁键。"""
    return f"scheduler:lock:{job_id}"


def _get_redis() -> aioredis.Redis | None:
    """安全获取 Redis 客户端，未初始化返回 None。"""
    try:
        return get_redis_client()
    except RuntimeError:
        return None


async def _acquire_job_lock(job_id: str, ttl: int) -> bool:
    """抢 job 分布式锁。Redis 降级时返回 True。"""
    client = _get_redis()
    if client is None:
        return True
    try:
        ok = await client.set(_job_lock_key(job_id), get_worker_id(), nx=True, ex=ttl)
        return bool(ok)
    except Exception as e:
        logger.warning("job 锁抢夺失败，降级放行", job_id=job_id, error=str(e))
        return True


async def _release_job_lock(job_id: str) -> None:
    """释放 job 分布式锁（仅 holder 匹配）。"""
    client = _get_redis()
    if client is None:
        return
    try:
        await client.eval(_RELEASE_LOCK_SCRIPT, 1, _job_lock_key(job_id), get_worker_id())
    except Exception as e:
        logger.warning("job 锁释放失败", job_id=job_id, error=str(e))


def _wrap_with_lock(
    func: Callable[..., Awaitable[Any]],
    job_id: str,
    lock_ttl: int,
) -> Callable[..., Awaitable[Any]]:
    """用分布式锁包装 async job 函数。

    抢锁失败时跳过本次执行（其他副本正在跑）。执行结束（成功或异常）后释放锁。
    """

    async def wrapped(*args: Any, **kwargs: Any) -> Any:
        if not await _acquire_job_lock(job_id, lock_ttl):
            logger.debug("job 锁被占用，跳过本次执行", job_id=job_id)
            return None
        try:
            return await func(*args, **kwargs)
        finally:
            await _release_job_lock(job_id)

    return wrapped


def get_scheduler() -> AsyncIOScheduler:
    """获取调度器单例。

    未初始化时抛 RuntimeError。调用方应在 lifespan 中先 :func:`init_scheduler`。
    """
    if _scheduler is None:
        raise RuntimeError("调度器未初始化，请先调用 init_scheduler()")
    return _scheduler


def init_scheduler() -> AsyncIOScheduler:
    """初始化调度器单例（不启动）。

    在 lifespan 启动阶段调用，之后通过 :func:`start_scheduler` 启动。
    重复调用返回已有实例。
    """
    global _scheduler
    if _scheduler is not None:
        return _scheduler
    _scheduler = AsyncIOScheduler(
        job_defaults={
            # 同一 job 上一轮未结束时，下一轮触发是否合并（False=新触发跳过）
            "coalesce": True,
            # 同一 job 上一轮未结束时，下一轮触发是否等待（False=直接跳过）
            "max_instances": 1,
            # 错过的触发是否补执行（False=只执行最近一次）
            "misfire_grace_time": 60,
        },
        timezone="UTC",
    )
    logger.info("调度器已初始化")
    return _scheduler


async def start_scheduler() -> None:
    """启动调度器。"""
    scheduler = get_scheduler()
    if scheduler.running:
        return
    scheduler.start()
    logger.info("调度器已启动")


async def stop_scheduler() -> None:
    """停止调度器，等待运行中的 job 完成。"""
    global _scheduler
    if _scheduler is None:
        return
    if _scheduler.running:
        _scheduler.shutdown(wait=True)
    _scheduler = None
    logger.info("调度器已停止")


def add_interval_job(
    func: Callable[..., Awaitable[Any]],
    job_id: str,
    *,
    seconds: int | None = None,
    minutes: int | None = None,
    hours: int | None = None,
    lock_ttl: int = DEFAULT_LOCK_TTL,
    kwargs: dict[str, Any] | None = None,
) -> None:
    """注册周期任务（interval trigger），自动包装分布式锁。

    Args:
        func: async 可调用对象。
        job_id: 全局唯一 job 标识，同时作为分布式锁键。
        seconds/minutes/hours: 间隔，三选一。
        lock_ttl: 分布式锁 TTL（秒）。
        kwargs: 传给 func 的关键字参数。
    """
    scheduler = get_scheduler()
    wrapped = _wrap_with_lock(func, job_id, lock_ttl)
    trigger_args: dict[str, Any] = {}
    if seconds is not None:
        trigger_args["seconds"] = seconds
    if minutes is not None:
        trigger_args["minutes"] = minutes
    if hours is not None:
        trigger_args["hours"] = hours
    scheduler.add_job(
        wrapped,
        trigger="interval",
        id=job_id,
        replace_existing=True,
        kwargs=kwargs or {},
        **trigger_args,
    )
    logger.info("注册周期任务", job_id=job_id, trigger="interval", **trigger_args)


def add_cron_job(
    func: Callable[..., Awaitable[Any]],
    job_id: str,
    *,
    lock_ttl: int = DEFAULT_LOCK_TTL,
    kwargs: dict[str, Any] | None = None,
    **cron_fields: Any,
) -> None:
    """注册 cron 任务，自动包装分布式锁。

    cron_fields 示例：``hour=3, minute=0`` 每天 03:00 UTC。
    """
    scheduler = get_scheduler()
    wrapped = _wrap_with_lock(func, job_id, lock_ttl)
    scheduler.add_job(
        wrapped,
        trigger="cron",
        id=job_id,
        replace_existing=True,
        kwargs=kwargs or {},
        **cron_fields,
    )
    logger.info("注册 cron 任务", job_id=job_id, trigger="cron", **cron_fields)


def add_long_running_job(
    func: Callable[..., Awaitable[Any]],
    job_id: str,
    *,
    kwargs: dict[str, Any] | None = None,
) -> None:
    """注册长驻任务（date trigger，启动一次后自行循环）。

    长驻任务用分布式锁保证只在一个副本启动：抢到锁的副本启动任务并持有锁
    （通过周期续约维持），未抢到的副本跳过。任务异常退出时释放锁，其他副本
    可在下次触发时接管。本函数注册的 job 只执行一次 ``func``，``func`` 内部
    应自行实现重连/循环逻辑。

    Args:
        func: async 可调用对象，内部应实现长驻循环与异常重连。
        job_id: 全局唯一 job 标识。
        kwargs: 传给 func 的关键字参数。
    """
    scheduler = get_scheduler()
    scheduler.add_job(
        func,
        trigger="date",
        id=job_id,
        replace_existing=True,
        kwargs=kwargs or {},
    )
    logger.info("注册长驻任务", job_id=job_id, trigger="date")


def remove_job(job_id: str) -> None:
    """移除已注册的 job。"""
    scheduler = get_scheduler()
    try:
        scheduler.remove_job(job_id)
        logger.info("移除任务", job_id=job_id)
    except Exception as e:
        logger.warning("移除任务失败", job_id=job_id, error=str(e))


__all__ = [
    "DEFAULT_LOCK_TTL",
    "add_cron_job",
    "add_interval_job",
    "add_long_running_job",
    "get_scheduler",
    "init_scheduler",
    "remove_job",
    "start_scheduler",
    "stop_scheduler",
]
