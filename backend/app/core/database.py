"""数据库连接与异步会话管理。

声明性基类 Base 定义在 app.models.base 中，此处仅管理引擎与会话。
"""

from __future__ import annotations

from collections.abc import AsyncIterator

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)

from app.core.config import settings

# 创建异步引擎（SQLite 不支持连接池参数）
_engine_kwargs: dict = {
    "echo": False,  # SQL echo 关闭，避免淹没日志；调试时手动设 True
    "pool_pre_ping": True,
    "future": True,
}
if not settings.DATABASE_URL.startswith("sqlite"):
    _engine_kwargs["pool_size"] = 10
    _engine_kwargs["max_overflow"] = 20
else:
    # SQLite: busy_timeout 缓解并发写锁（demo/开发用，生产用 PostgreSQL）
    # timeout=30 让 aiosqlite 在锁冲突时等待 30s 而非立即报错
    _engine_kwargs["connect_args"] = {"timeout": 30, "check_same_thread": False}
    # SQLite 用 NullPool 避免连接池在 async 下的问题（每个请求独立连接）
    from sqlalchemy.pool import NullPool
    _engine_kwargs["poolclass"] = NullPool

engine = create_async_engine(settings.DATABASE_URL, **_engine_kwargs)

# SQLite 启用 WAL 模式（缓解读写并发锁，demo/开发用）
if settings.DATABASE_URL.startswith("sqlite"):
    from sqlalchemy import event

    @event.listens_for(engine.sync_engine, "connect")
    def _set_sqlite_pragma(dbapi_conn, connection_record):  # noqa: ANN001
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=30000")
        cursor.close()

# 创建异步会话工厂
async_session_factory = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
)


async def get_db() -> AsyncIterator[AsyncSession]:
    """获取数据库会话的依赖注入函数。

    用法::

        @router.get("/items")
        async def list_items(db: AsyncSession = Depends(get_db)):
            ...
    """
    async with async_session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()
