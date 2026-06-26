"""Demo 样例数据注入脚本。

供 docker-compose.demo.yml 的 backend 容器在 migrate 后调用，注入租户、
用户、角色、权限、检测规则、RTR 服务、客户等系统配置样例，使新用户登录
后即见有内容的界面。

幂等：重复执行不会重复创建（依赖 init_system_config_data 的逻辑）。

用法::

    python -m app.scripts.seed_demo_data
"""

from __future__ import annotations

import asyncio
import sys

from app.core.database import async_session_factory
from app.core.logging import get_logger, setup_logging
from app.core.sample_data import init_system_config_data

logger = get_logger("app.seed_demo")


async def main() -> None:
    """注入 demo 样例数据。"""
    setup_logging()
    logger.info("开始注入 demo 样例数据")
    try:
        async with async_session_factory() as db:
            result = await init_system_config_data(db)
            await db.commit()
        logger.info("demo 样例数据注入完成", **result)
    except Exception as e:
        logger.error("demo 样例数据注入失败", error=str(e), exc_info=True)
        # 不阻塞启动（数据可能已部分存在）
        sys.exit(0)


if __name__ == "__main__":
    asyncio.run(main())
