"""RRDP 客户端单元测试。

验证 notification 解析与 delta/snapshot 决策逻辑（不依赖网络）。
完整的网络抓取测试在 Phase 1.5 接入 rpki_sync_service 后用真实 RRDP 数据覆盖。
"""

from __future__ import annotations

from app.services.rrdp_client import (
    RRDPNotification,
    _object_type_from_uri,
    select_deltas_to_apply,
)


def test_object_type_from_uri() -> None:
    """URI 后缀正确映射到对象类型。"""
    assert _object_type_from_uri("rsync://example.repo/A.cer") == "certificate"
    assert _object_type_from_uri("rsync://example.repo/roa/B.roa") == "roa"
    assert _object_type_from_uri("rsync://example.repo/C.mft") == "manifest"
    assert _object_type_from_uri("rsync://example.repo/D.crl") == "crl"
    assert _object_type_from_uri("rsync://example.repo/E.gbr") == "ghostbusters"
    assert _object_type_from_uri("rsync://example.repo/unknown.txt") == "unknown"


def _make_notification(serial: int, deltas: list[int]) -> RRDPNotification:
    """构造测试用 notification（delta serial 列表倒序）。"""
    return RRDPNotification(
        session_id="test-session",
        serial=serial,
        snapshot_uri="https://example.repo/snapshot.xml",
        snapshot_hash=None,
        deltas=[{"serial": s, "uri": f"https://example.repo/delta-{s}.xml", "hash": None} for s in sorted(deltas, reverse=True)],
    )


def test_select_deltas_first_sync_uses_snapshot() -> None:
    """首次同步（local_serial=None）必须走 snapshot。"""
    notification = _make_notification(serial=10, deltas=[8, 9, 10])
    need_snapshot, deltas = select_deltas_to_apply(notification, None)
    assert need_snapshot is True
    assert deltas == []


def test_select_deltas_already_up_to_date() -> None:
    """本地 serial 已等于远端 serial，无需操作。"""
    notification = _make_notification(serial=10, deltas=[8, 9, 10])
    need_snapshot, deltas = select_deltas_to_apply(notification, 10)
    assert need_snapshot is False
    assert deltas == []


def test_select_deltas_continuous() -> None:
    """本地 serial 连续，选择从 local+1 到 remote 的 delta。"""
    notification = _make_notification(serial=10, deltas=[8, 9, 10])
    need_snapshot, deltas = select_deltas_to_apply(notification, 8)
    assert need_snapshot is False
    assert [d["serial"] for d in deltas] == [9, 10]


def test_select_deltas_gap_falls_back_to_snapshot() -> None:
    """delta 不连续（缺中间 serial）回退 snapshot。"""
    # 远端 serial=10，但只有 delta 9 和 10，缺 8
    notification = _make_notification(serial=10, deltas=[9, 10])
    need_snapshot, deltas = select_deltas_to_apply(notification, 7)
    assert need_snapshot is True
    assert deltas == []
