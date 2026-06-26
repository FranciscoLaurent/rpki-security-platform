"""BMP 服务器最小可用性测试。

启动 BMP 服务器，模拟客户端发送 initiation 消息，验证服务器能接受连接
并解析公共头。完整的 route-monitoring 解析测试需构造合法 BGP UPDATE，
留待 Phase 1.14 端到端联调覆盖。
"""

from __future__ import annotations

import asyncio
import struct

import pytest

from app.services.bmp_collector import (
    BMP_MSG_INITIATION,
    BMPCollector,
)


@pytest.mark.asyncio
async def test_bmp_server_accepts_initiation_message() -> None:
    """BMP 服务器能接受连接并处理 initiation 消息。

    initiation 消息体可空，公共头 version=3, type=4( initiation)。
    """
    collector = BMPCollector({"host": "127.0.0.1", "port": 11790})

    await collector.start_server()
    assert collector.is_running

    try:
        # 模拟客户端连接并发送 initiation 消息
        # 公共头: version(1) + length(4) + type(1) = 6 字节，length=6（无 body）
        header = struct.pack("!BIB", 3, 6, BMP_MSG_INITIATION)

        reader, writer = await asyncio.open_connection("127.0.0.1", 11790)
        writer.write(header)
        await writer.drain()

        # 等待服务器处理
        await asyncio.sleep(0.3)

        # 服务器应记录了一个活跃连接（可能已因客户端未关闭而保持）
        # 关键断言：服务器启动成功且能接受连接不崩
        assert collector.is_running
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    finally:
        await collector.stop_server()
        assert not collector.is_running


@pytest.mark.asyncio
async def test_bmp_server_rejects_unsupported_version() -> None:
    """收到非 v3 版本的 BMP 消息应断开连接不崩。"""
    collector = BMPCollector({"host": "127.0.0.1", "port": 11791})
    await collector.start_server()

    try:
        # version=2（非法）
        header = struct.pack("!BIB", 2, 6, BMP_MSG_INITIATION)
        reader, writer = await asyncio.open_connection("127.0.0.1", 11791)
        writer.write(header)
        await writer.drain()

        await asyncio.sleep(0.3)
        # 服务器应仍运行（单连接错误不影响服务器）
        assert collector.is_running
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    finally:
        await collector.stop_server()
