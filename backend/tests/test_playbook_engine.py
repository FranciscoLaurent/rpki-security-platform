"""Playbook 引擎与工单 SLA 单元测试。

覆盖：
- Playbook 匹配（具体度优先、通配）
- 处置动作注册与执行（低危直接执行、高危生成 pending）
- 工单 SLA 时限计算与超时升级扫描

使用 MagicMock 模拟 db 与 Alert/Incident 对象，不依赖真实数据库。
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest

from app.services.playbook_engine import (
    _ACTION_REGISTRY,
    is_high_risk,
    register_action,
    trigger_playbooks,
)
from app.services.ticket_service import (
    _priority_to_severity,
    _severity_to_priority,
    scan_sla_breaches,
)


def _make_playbook(
    name: str = "test",
    alert_type: str | None = None,
    severity: str | None = None,
    actions: list[dict[str, Any]] | None = None,
    require_approval: bool = True,
    enabled: bool = True,
) -> MagicMock:
    """构造 mock Playbook。"""
    pb = MagicMock()
    pb.id = 1
    pb.name = name
    pb.alert_type = alert_type
    pb.severity = severity
    pb.actions = actions or [{"action": "contact_asn", "params": {}}]
    pb.require_approval = require_approval
    pb.enabled = enabled
    return pb


def _make_alert(
    alert_type: str = "origin_as_hijack",
    severity: str = "P1",
    prefix: str = "1.1.1.0/24",
    origin_as: int = 999,
    incident_id: int | None = None,
) -> MagicMock:
    """构造 mock Alert。"""
    alert = MagicMock()
    alert.id = 100
    alert.alert_type = alert_type
    alert.severity = severity
    alert.prefix = prefix
    alert.origin_as = origin_as
    alert.as_path = [64512, 64513, 999]
    alert.incident_id = incident_id
    return alert


def _make_db(playbooks: list[MagicMock]) -> AsyncMock:
    """构造 mock db，execute 返回 playbooks 列表。"""
    db = AsyncMock()
    result = MagicMock()
    result.scalars.return_value.all.return_value = playbooks
    db.execute.return_value = result
    # flush/commit 直接 await
    db.flush = AsyncMock()
    db.commit = AsyncMock()
    return db


# ──────────────────────────────────────────────
# 高危判断
# ──────────────────────────────────────────────


def test_is_high_risk() -> None:
    """高危动作集合判断。"""
    assert is_high_risk("fix_roa") is True
    assert is_high_risk("announce_legitimate_prefix") is True
    assert is_high_risk("scrubber_coordination") is True
    assert is_high_risk("contact_asn") is False
    assert is_high_risk("adjust_policy") is False


# ──────────────────────────────────────────────
# 动作注册
# ──────────────────────────────────────────────


def test_register_action() -> None:
    """register_action 装饰器应注册到全局表。"""
    @register_action("_test_action_xyz")
    async def _test_action(db: Any, alert: Any, params: dict[str, Any]) -> dict[str, Any]:
        return {"success": True, "message": "test"}

    assert "_test_action_xyz" in _ACTION_REGISTRY
    # 清理避免污染其他测试
    del _ACTION_REGISTRY["_test_action_xyz"]


# ──────────────────────────────────────────────
# Playbook 匹配
# ──────────────────────────────────────────────


@pytest.mark.asyncio
async def test_trigger_playbooks_no_match_returns_empty() -> None:
    """无匹配 Playbook 时返回空列表。"""
    db = _make_db([_make_playbook(alert_type="moas")])
    alert = _make_alert(alert_type="origin_as_hijack")
    actions = await trigger_playbooks(db, alert)
    assert actions == []


@pytest.mark.asyncio
async def test_trigger_playbooks_high_risk_generates_pending() -> None:
    """高危动作应生成 pending RemediationAction（不直接执行）。"""
    # fix_roa 是高危动作，注册一个真实函数以便不跳过
    @register_action("fix_roa")
    async def _fix_roa(db: Any, alert: Any, params: dict[str, Any]) -> dict[str, Any]:
        return {"success": True, "message": "fixed"}

    try:
        playbook = _make_playbook(
            actions=[{"action": "fix_roa", "params": {"prefix": "1.1.1.0/24"}}],
            require_approval=True,
        )
        db = _make_db([playbook])
        # db.add 需捕获 RemediationAction
        added: list[Any] = []
        db.add = MagicMock(side_effect=lambda obj: added.append(obj))

        alert = _make_alert()
        actions = await trigger_playbooks(db, alert)

        assert len(actions) == 1
        assert actions[0].status == "pending"  # 高危 → pending
        assert actions[0].is_auto_generated is True
        assert actions[0].action_type == "fix_roa"
    finally:
        del _ACTION_REGISTRY["fix_roa"]


@pytest.mark.asyncio
async def test_trigger_playbooks_low_risk_direct_execute() -> None:
    """低危且 require_approval=False 的动作应直接执行（completed）。"""
    playbook = _make_playbook(
        actions=[{"action": "contact_asn", "params": {}}],
        require_approval=False,
    )
    db = _make_db([playbook])
    db.add = MagicMock()

    alert = _make_alert()
    actions = await trigger_playbooks(db, alert)

    assert len(actions) == 1
    # contact_asn 已内置注册，低危无审批 → 直接执行 → completed
    assert actions[0].status == "completed"
    assert actions[0].action_type == "contact_asn"


@pytest.mark.asyncio
async def test_trigger_playbooks_specificity_ordering() -> None:
    """应优先匹配最具体的 Playbook（type+severity 都指定）。"""
    generic = _make_playbook(name="generic", alert_type=None, severity=None)
    specific = _make_playbook(name="specific", alert_type="origin_as_hijack", severity="P1")
    # specific 在列表后，但具体度高应被选中
    db = _make_db([generic, specific])
    selected_playbook: list[str] = []
    db.add = MagicMock(
        side_effect=lambda obj: selected_playbook.append(
            obj.description.split("'")[1] if obj.description else ""
        )
    )

    alert = _make_alert(alert_type="origin_as_hijack", severity="P1")
    await trigger_playbooks(db, alert)

    # 选中的应是 specific
    assert "specific" in selected_playbook


# ──────────────────────────────────────────────
# SLA 辅助函数
# ──────────────────────────────────────────────


def test_severity_priority_mapping() -> None:
    """严重等级与优先级互转。"""
    assert _severity_to_priority("P0") == "immediate"
    assert _severity_to_priority("P1") == "high"
    assert _severity_to_priority("P2") == "medium"
    assert _priority_to_severity("immediate") == "P0"
    assert _priority_to_severity("high") == "P1"
    assert _priority_to_severity("medium") == "P2"


# ──────────────────────────────────────────────
# SLA 超时扫描
# ──────────────────────────────────────────────


@pytest.mark.asyncio
async def test_scan_sla_breaches_escalates_overdue_ticket() -> None:
    """超时未认领的工单应被升级。"""
    now = datetime.now(UTC)
    overdue_ticket = MagicMock()
    overdue_ticket.id = 1
    overdue_ticket.ticket_no = "T-001"
    overdue_ticket.sla_due_at = now - timedelta(minutes=5)  # 已过期
    overdue_ticket.status = "open"
    overdue_ticket.escalation_level = 0
    overdue_ticket.priority = "high"

    # mock db：第一次 execute 返回工单列表，第二次（查 SLA 策略）返回空
    db = AsyncMock()
    result1 = MagicMock()
    result1.scalars.return_value.all.return_value = [overdue_ticket]
    result2 = MagicMock()
    result2.scalar_one_or_none.return_value = None  # 无 SLA 策略
    db.execute.side_effect = [result1, result2]
    db.flush = AsyncMock()
    db.commit = AsyncMock()

    stats = await scan_sla_breaches(db)

    assert stats["checked"] == 1
    assert stats["escalated"] == 1
    assert overdue_ticket.escalation_level == 1
    assert overdue_ticket.status == "escalated"


@pytest.mark.asyncio
async def test_scan_sla_breaches_skips_closed_tickets() -> None:
    """已关闭工单不扫描。"""
    now = datetime.now(UTC)
    closed_ticket = MagicMock()
    closed_ticket.sla_due_at = now - timedelta(minutes=10)
    closed_ticket.status = "closed"
    closed_ticket.escalation_level = 0

    db = AsyncMock()
    result = MagicMock()
    result.scalars.return_value.all.return_value = []  # 查询已过滤 closed
    db.execute.return_value = result
    db.flush = AsyncMock()
    db.commit = AsyncMock()

    stats = await scan_sla_breaches(db)
    assert stats["checked"] == 0
    assert stats["escalated"] == 0
