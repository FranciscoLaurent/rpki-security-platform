"""跨副本运行态注册表。

将原先进程内字典（``bgp_collector_service._running_tasks``、
``rtr_service._running_engines``）的可观测状态迁移到 Redis，使多副本部署下
任一副本都能查看全局运行态，并通过启动锁避免多副本重复启动同一资源。

设计要点：

- **注册项**：Redis Hash ``runtime:{ns}:reg``，field 为资源 key，value 为
  JSON ``{"holder": 副本标识, "payload": 业务数据, "started_at": ISO 时间}``。
  用于全局可见性（"谁在跑、跑了多久"）。
- **心跳**：独立 key ``runtime:{ns}:hb:{key}`` 带 TTL。心跳 key 过期即视为
  该副本已死，注册项可被清理或抢占。注册时同时写心跳，业务层需周期续约。
- **启动锁**：``runtime:{ns}:startlock:{key}`` 用 ``SET NX EX`` 抢占，
  防止多副本同时启动同一资源（如同一 RTR server_id）。锁带 holder 标识，
  释放时用 Lua 脚本校验 holder，避免误释放他人锁。
- **本地引擎引用**：对于持有 socket/连接等不可序列化对象的服务（如 RTR
  引擎），业务层自行维护进程内 dict，本模块只负责全局注册与锁。

Redis 不可用时降级为进程内字典（单副本语义），保证开发态可用。
"""

from __future__ import annotations

import json
import socket
import uuid
from datetime import UTC, datetime
from typing import Any

import redis.asyncio as aioredis
from structlog.stdlib import BoundLogger

from app.core.logging import get_logger
from app.core.redis import get_redis_client

logger: BoundLogger = get_logger("app.runtime_state")

# 本副本唯一标识（进程级）。多副本部署下用于区分注册项归属。
_WORKER_ID = f"{socket.gethostname()}-{uuid.uuid4().hex[:8]}"

# 默认心跳 TTL（秒）。业务层应以此间隔续约。
DEFAULT_HEARTBEAT_TTL = 300

# 默认启动锁 TTL（秒）。需大于服务冷启动耗时，避免启动途中锁过期被他人抢。
DEFAULT_START_LOCK_TTL = 60

# 释放启动锁的 Lua 脚本：仅当 holder 匹配才删除，避免误释放。
_RELEASE_LOCK_SCRIPT = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
else
    return 0
end
"""


def get_worker_id() -> str:
    """返回当前副本唯一标识。"""
    return _WORKER_ID


def _now_iso() -> str:
    """当前 UTC 时间 ISO 字符串。"""
    return datetime.now(UTC).isoformat()


def _reg_hash_key(namespace: str) -> str:
    return f"runtime:{namespace}:reg"


def _heartbeat_key(namespace: str, key: str) -> str:
    return f"runtime:{namespace}:hb:{key}"


def _start_lock_key(namespace: str, key: str) -> str:
    return f"runtime:{namespace}:startlock:{key}"


class RuntimeRegistry:
    """跨副本运行态注册表。

    每个实例绑定一个命名空间（如 ``bgp_tasks``、``rtr_engines``），
    提供注册、心跳续约、查询、注销与启动锁能力。

    Redis 不可用时降级为进程内字典，仅保留单副本语义，不抛异常。
    """

    def __init__(self, namespace: str) -> None:
        """初始化注册表。

        Args:
            namespace: 命名空间，用于隔离不同业务（bgp_tasks / rtr_engines 等）。
        """
        self._namespace = namespace
        # 降级用的进程内字典：{key: {"holder": ..., "payload": ..., "started_at": ...}}
        self._fallback: dict[str, dict[str, Any]] = {}

    def _get_client(self) -> aioredis.Redis | None:
        """安全获取 Redis 客户端，未初始化时返回 None 触发降级。"""
        try:
            return get_redis_client()
        except RuntimeError:
            return None

    async def acquire_start_lock(
        self,
        key: str,
        ttl: int = DEFAULT_START_LOCK_TTL,
    ) -> bool:
        """抢占启动锁。

        用于"启动某资源"这一临界区，防止多副本同时启动同一资源。
        抢锁成功后，业务层应在资源注册完成或启动失败时调用
        :meth:`release_start_lock` 释放。

        Args:
            key: 资源标识（如数据源 ID、RTR 服务 ID）。
            ttl: 锁 TTL（秒）。

        Returns:
            是否抢锁成功。Redis 降级时返回 True（单副本无竞争）。
        """
        client = self._get_client()
        if client is None:
            return True
        lock_key = _start_lock_key(self._namespace, key)
        try:
            ok = await client.set(lock_key, _WORKER_ID, nx=True, ex=ttl)
            return bool(ok)
        except Exception as e:
            logger.warning(
                "启动锁抢夺失败，降级放行",
                namespace=self._namespace,
                key=key,
                error=str(e),
            )
            return True

    async def release_start_lock(self, key: str) -> None:
        """释放启动锁。

        仅当锁归属当前副本时才删除，避免误释放他人锁。

        Args:
            key: 资源标识。
        """
        client = self._get_client()
        if client is None:
            return
        lock_key = _start_lock_key(self._namespace, key)
        try:
            await client.eval(_RELEASE_LOCK_SCRIPT, 1, lock_key, _WORKER_ID)
        except Exception as e:
            logger.warning(
                "启动锁释放失败",
                namespace=self._namespace,
                key=key,
                error=str(e),
            )

    async def register(
        self,
        key: str,
        payload: Any,
        heartbeat_ttl: int = DEFAULT_HEARTBEAT_TTL,
    ) -> bool:
        """注册运行态项。

        同时写入注册 Hash 与心跳 key。注册前应已通过 :meth:`acquire_start_lock`
        获取启动锁；注册完成后应调用 :meth:`release_start_lock` 释放锁。

        Args:
            key: 资源标识。
            payload: 业务数据（可 JSON 序列化，如 task_id 字符串或引擎元信息）。
            heartbeat_ttl: 心跳 TTL（秒）。业务层需按此间隔调用 :meth:`renew_heartbeat`。

        Returns:
            是否注册成功。Redis 降级时写进程内字典并返回 True。
        """
        entry = {
            "holder": _WORKER_ID,
            "payload": payload,
            "started_at": _now_iso(),
        }
        client = self._get_client()
        if client is None:
            self._fallback[key] = entry
            return True
        reg_key = _reg_hash_key(self._namespace)
        hb_key = _heartbeat_key(self._namespace, key)
        try:
            pipe = client.pipeline()
            pipe.hset(reg_key, key, json.dumps(entry, ensure_ascii=False, default=str))
            pipe.set(hb_key, _WORKER_ID, ex=heartbeat_ttl)
            await pipe.execute()
            return True
        except Exception as e:
            logger.warning(
                "运行态注册失败，降级到进程内",
                namespace=self._namespace,
                key=key,
                error=str(e),
            )
            self._fallback[key] = entry
            return True

    async def renew_heartbeat(
        self,
        key: str,
        heartbeat_ttl: int = DEFAULT_HEARTBEAT_TTL,
    ) -> bool:
        """续约心跳。

        业务层应在资源存活期间周期调用（建议间隔为 ``heartbeat_ttl / 3``）。
        心跳过期后，该项将被视为僵尸，可被 :meth:`cleanup_stale` 清理。

        Args:
            key: 资源标识。
            heartbeat_ttl: 心跳 TTL（秒）。

        Returns:
            是否续约成功。
        """
        client = self._get_client()
        if client is None:
            return key in self._fallback
        hb_key = _heartbeat_key(self._namespace, key)
        try:
            # 仅当心跳 key 仍存在时续约；若已过期说明注册已失效，不复活
            return bool(await client.expire(hb_key, heartbeat_ttl))
        except Exception as e:
            logger.warning(
                "心跳续约失败",
                namespace=self._namespace,
                key=key,
                error=str(e),
            )
            return False

    async def unregister(self, key: str) -> bool:
        """注销运行态项。

        同时删除注册 Hash 中的 field 与心跳 key。
        不会释放启动锁（启动锁由启动流程单独管理）。

        Args:
            key: 资源标识。

        Returns:
            是否注销成功（项原本存在则 True）。
        """
        client = self._get_client()
        if client is None:
            return self._fallback.pop(key, None) is not None
        reg_key = _reg_hash_key(self._namespace)
        hb_key = _heartbeat_key(self._namespace, key)
        try:
            pipe = client.pipeline()
            pipe.hdel(reg_key, key)
            pipe.delete(hb_key)
            results = await pipe.execute()
            return bool(results[0])
        except Exception as e:
            logger.warning(
                "运行态注销失败",
                namespace=self._namespace,
                key=key,
                error=str(e),
            )
            return False

    async def is_registered(self, key: str) -> bool:
        """判断资源是否已注册且心跳存活。"""
        client = self._get_client()
        if client is None:
            return key in self._fallback
        hb_key = _heartbeat_key(self._namespace, key)
        try:
            # 心跳存在即视为存活（注册 Hash 可能残留僵尸，以心跳为准）
            return bool(await client.exists(hb_key))
        except Exception as e:
            logger.warning(
                "运行态查询失败",
                namespace=self._namespace,
                key=key,
                error=str(e),
            )
            return key in self._fallback

    async def get(self, key: str) -> dict[str, Any] | None:
        """获取单个注册项详情。

        Returns:
            ``{"holder", "payload", "started_at"}`` 字典，不存在或心跳过期返回 None。
        """
        client = self._get_client()
        if client is None:
            return self._fallback.get(key)
        reg_key = _reg_hash_key(self._namespace)
        hb_key = _heartbeat_key(self._namespace, key)
        try:
            pipe = client.pipeline()
            pipe.hget(reg_key, key)
            pipe.exists(hb_key)
            raw, alive = await pipe.execute()
            if not raw or not alive:
                return None
            return json.loads(raw)
        except Exception as e:
            logger.warning(
                "运行态读取失败",
                namespace=self._namespace,
                key=key,
                error=str(e),
            )
            return self._fallback.get(key)

    async def list_all(self) -> dict[str, dict[str, Any]]:
        """列出所有存活注册项。

        Returns:
            ``{key: {"holder", "payload", "started_at"}}`` 字典。
        """
        client = self._get_client()
        if client is None:
            return dict(self._fallback)
        reg_key = _reg_hash_key(self._namespace)
        try:
            raw_map = await client.hgetall(reg_key)
        except Exception as e:
            logger.warning(
                "运行态列表读取失败，降级到进程内",
                namespace=self._namespace,
                error=str(e),
            )
            return dict(self._fallback)
        result: dict[str, dict[str, Any]] = {}
        # 逐项校验心跳，过滤僵尸
        for key, raw in raw_map.items():
            hb_key = _heartbeat_key(self._namespace, key)
            try:
                if not await client.exists(hb_key):
                    continue
            except Exception:
                continue
            try:
                result[key] = json.loads(raw)
            except (json.JSONDecodeError, TypeError):
                continue
        return result

    async def cleanup_stale(self) -> int:
        """清理心跳已过期的僵尸注册项。

        建议由调度器周期调用（如每分钟）。

        Returns:
            清理的项数。
        """
        client = self._get_client()
        if client is None:
            return 0
        reg_key = _reg_hash_key(self._namespace)
        try:
            raw_map = await client.hgetall(reg_key)
        except Exception as e:
            logger.warning(
                "僵尸清理读取失败",
                namespace=self._namespace,
                error=str(e),
            )
            return 0
        removed = 0
        for key in raw_map:
            hb_key = _heartbeat_key(self._namespace, key)
            try:
                if not await client.exists(hb_key):
                    await client.hdel(reg_key, key)
                    removed += 1
            except Exception:
                continue
        if removed:
            logger.info(
                "清理僵尸运行态",
                namespace=self._namespace,
                removed=removed,
            )
        return removed


# ──────────────────────────────────────────────
# 预定义命名空间单例
# ──────────────────────────────────────────────

#: BGP 采集任务运行态（key=数据源 ID，payload=task_id 字符串）
bgp_tasks_registry = RuntimeRegistry("bgp_tasks")

#: RTR 引擎运行态（key=server_id，payload=引擎元信息如 listen_host:port）
#: 引擎对象本身仍由 rtr_service 进程内字典持有，此处仅做全局可见性与启动锁
rtr_engines_registry = RuntimeRegistry("rtr_engines")


__all__ = [
    "DEFAULT_HEARTBEAT_TTL",
    "DEFAULT_START_LOCK_TTL",
    "RuntimeRegistry",
    "bgp_tasks_registry",
    "get_worker_id",
    "rtr_engines_registry",
]
