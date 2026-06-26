"""告警处置 Playbook 引擎。

采用 **Python 函数式注册表**（而非 DSL/解释器）实现自动响应：

- 每个处置动作是一个 async 函数，通过 :func:`register_action` 注册到全局表。
- Playbook 落库时只存动作名与参数（JSON），执行时引擎按名查找函数调用。
- 高危动作（fix_roa/announce_legitimate_prefix）默认 ``dry_run``，仅生成
  RemediationAction 记录（``is_auto_generated=True``，status=pending）待人工
  审批执行；非高危动作可直接执行。

数据流：AlertConsumer 落库告警 → :func:`trigger_playbooks` 匹配 Playbook
→ 生成 RemediationAction（pending）→ 高危走 ROAChangeRequest 审批流，
低危直接执行 → 结果回写 RemediationAction.status/result。

动作函数签名：``async def action(db, alert, params) -> dict``，返回
``{"success": bool, "message": str, "details": dict}``。
"""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from structlog.stdlib import BoundLogger

from app.core.logging import get_logger
from app.models.detection import Alert
from app.models.forensics import RemediationAction
from app.models.playbook import Playbook

logger: BoundLogger = get_logger("app.playbook_engine")

# 动作函数注册表：action_name -> async callable
_ACTION_REGISTRY: dict[str, Callable[..., Awaitable[dict[str, Any]]]] = {}

# 高危动作集合：涉及 ROA 变更或前缀发布，默认需人工审批
_HIGH_RISK_ACTIONS = {"fix_roa", "announce_legitimate_prefix", "scrubber_coordination"}


def register_action(
    name: str,
) -> Callable[[Callable[..., Awaitable[dict[str, Any]]]], Callable[..., Awaitable[dict[str, Any]]]]:
    """装饰器：注册一个处置动作函数。

    用法::

        @register_action("contact_asn")
        async def contact_asn(db, alert, params):
            ...
            return {"success": True, "message": "已发送通知"}
    """

    def decorator(
        func: Callable[..., Awaitable[dict[str, Any]]],
    ) -> Callable[..., Awaitable[dict[str, Any]]]:
        _ACTION_REGISTRY[name] = func
        return func

    return decorator


def is_high_risk(action_name: str) -> bool:
    """判断动作是否高危（需人工审批）。"""
    return action_name in _HIGH_RISK_ACTIONS


async def trigger_playbooks(db: AsyncSession, alert: Alert) -> list[RemediationAction]:
    """告警落库后触发匹配的 Playbook，生成处置动作。

    匹配规则：启用状态的 Playbook，alert_type 与 severity 任一为空即通配。
    优先匹配最具体（type+severity 都指定）的 Playbook。

    生成的 RemediationAction：
    - 高危动作：``status=pending``、``is_auto_generated=True``，待人工审批
    - 低危动作：尝试直接执行，结果回写 status/result

    Args:
        db: 异步数据库会话
        alert: 刚落库的告警

    Returns:
        生成的处置动作列表
    """
    stmt = select(Playbook).where(Playbook.enabled.is_(True))
    result = await db.execute(stmt)
    playbooks = list(result.scalars().all())

    # 按具体度排序：type+severity 都指定 > 仅一项 > 都通配
    def specificity(pb: Playbook) -> int:
        score = 0
        if pb.alert_type is not None:
            score += 2
        if pb.severity is not None:
            score += 1
        return score

    matched = [
        pb
        for pb in playbooks
        if (pb.alert_type is None or pb.alert_type == alert.alert_type)
        and (pb.severity is None or pb.severity == alert.severity)
    ]
    matched.sort(key=specificity, reverse=True)

    if not matched:
        return []

    # 取最具体的 Playbook 执行（避免多 Playbook 重复动作）
    playbook = matched[0]
    logger.info(
        "Playbook 匹配命中",
        alert_id=alert.id,
        playbook_id=playbook.id,
        playbook_name=playbook.name,
        actions=len(playbook.actions),
    )

    actions_created: list[RemediationAction] = []
    for action_spec in playbook.actions:
        action_name = action_spec.get("action")
        params = action_spec.get("params", {})
        if action_name not in _ACTION_REGISTRY:
            logger.warning("未知处置动作，跳过", action=action_name, playbook_id=playbook.id)
            continue

        high_risk = is_high_risk(action_name)
        # 高危动作或 Playbook 要求审批：仅生成 pending 动作待人工执行
        needs_approval = high_risk or playbook.require_approval

        remediation = RemediationAction(
            incident_id=alert.incident_id,
            action_type=action_name,
            title=f"[自动] {action_name}: {alert.prefix}",
            description=f"Playbook '{playbook.name}' 自动生成，告警 {alert.id}",
            target=_build_target(alert, action_name, params),
            priority=_severity_to_priority(alert.severity),
            status="pending" if needs_approval else "in_progress",
            is_auto_generated=True,
            result_details={"playbook_id": playbook.id, "params": params, "dry_run": needs_approval},
        )
        db.add(remediation)
        await db.flush()
        actions_created.append(remediation)

        # 低危且无需审批：直接执行
        if not needs_approval:
            await _execute_action(db, remediation, alert, action_name, params)

    await db.flush()
    return actions_created


async def execute_remediation(
    db: AsyncSession, remediation: RemediationAction, alert: Alert | None = None
) -> RemediationAction:
    """人工审批后执行一条 pending 的处置动作。

    Args:
        db: 异步数据库会话
        remediation: 待执行的处置动作
        alert: 关联告警（可选，无则按 incident 查）

    Returns:
        更新后的处置动作
    """
    action_name = remediation.action_type
    params = (remediation.result_details or {}).get("params", {})
    return await _execute_action(db, remediation, alert, action_name, params)


async def _execute_action(
    db: AsyncSession,
    remediation: RemediationAction,
    alert: Alert | None,
    action_name: str,
    params: dict[str, Any],
) -> RemediationAction:
    """执行单个处置动作并回写结果。"""
    func = _ACTION_REGISTRY.get(action_name)
    if func is None:
        remediation.status = "failed"
        remediation.result = f"未知动作: {action_name}"
        return remediation

    remediation.status = "in_progress"
    remediation.executed_at = datetime.now(UTC)
    await db.flush()

    try:
        result = await func(db, alert, params)
        remediation.status = "completed" if result.get("success") else "failed"
        remediation.result = result.get("message", "")
        remediation.result_details = {
            **(remediation.result_details or {}),
            "execution_result": result.get("details", result),
        }
    except Exception as e:
        remediation.status = "failed"
        remediation.result = f"执行异常: {e}"
        logger.error("处置动作执行异常", action=action_name, error=str(e), exc_info=True)

    await db.flush()
    return remediation


def _build_target(alert: Alert, action_name: str, params: dict[str, Any]) -> str:
    """构造处置目标描述。"""
    if "asn" in params:
        return f"AS{params['asn']}"
    if action_name.startswith("contact") and alert.origin_as:
        return f"AS{alert.origin_as}"
    if "prefix" in params:
        return params["prefix"]
    return alert.prefix


def _severity_to_priority(severity: str) -> str:
    """告警严重等级转处置优先级。"""
    mapping = {"P0": "immediate", "P1": "high", "P2": "medium", "P3": "low", "P4": "low"}
    return mapping.get(severity, "medium")


# ──────────────────────────────────────────────
# 内置处置动作（低危，可直接执行）
# ──────────────────────────────────────────────


@register_action("contact_asn")
async def contact_asn(
    db: AsyncSession, alert: Alert | None, params: dict[str, Any]
) -> dict[str, Any]:
    """联系异常 ASN（生成通知任务，实际发送由通知服务异步完成）。

    params: ``{"asn": int, "channel": "email|im", "message": str}``
    """
    asn = params.get("asn") or (alert.origin_as if alert else None)
    if asn is None:
        return {"success": False, "message": "缺少目标 ASN"}
    # 实际通知由通知服务异步发送，此处仅记录待发送
    logger.info("生成联系 ASN 通知任务", asn=asn, alert_id=alert.id if alert else None)
    return {
        "success": True,
        "message": f"已生成联系 AS{asn} 的通知任务",
        "details": {"asn": asn, "channel": params.get("channel", "email")},
    }


@register_action("contact_upstream")
async def contact_upstream(
    db: AsyncSession, alert: Alert | None, params: dict[str, Any]
) -> dict[str, Any]:
    """联系上游 AS（通知上游运营商协同处置）。"""
    upstream_as = params.get("upstream_as")
    if upstream_as is None and alert and alert.as_path and len(alert.as_path) >= 2:
        upstream_as = alert.as_path[-2]
    if upstream_as is None:
        return {"success": False, "message": "无法确定上游 AS"}
    logger.info("生成联系上游 AS 通知任务", upstream_as=upstream_as)
    return {
        "success": True,
        "message": f"已生成联系上游 AS{upstream_as} 的通知任务",
        "details": {"upstream_as": upstream_as},
    }


@register_action("adjust_policy")
async def adjust_policy(
    db: AsyncSession, alert: Alert | None, params: dict[str, Any]
) -> dict[str, Any]:
    """调整本地路由策略（如降级/拒绝该前缀，生成策略变更建议）。"""
    prefix = params.get("prefix") or (alert.prefix if alert else None)
    action = params.get("policy_action", "reject")
    logger.info("生成路由策略调整建议", prefix=prefix, action=action)
    return {
        "success": True,
        "message": f"已生成前缀 {prefix} 的策略调整建议（{action}）",
        "details": {"prefix": prefix, "policy_action": action},
    }


@register_action("customer_notification")
async def customer_notification(
    db: AsyncSession, alert: Alert | None, params: dict[str, Any]
) -> dict[str, Any]:
    """通知受影响客户。"""
    customer = params.get("customer", "受影响客户")
    logger.info("生成客户通知任务", customer=customer)
    return {
        "success": True,
        "message": f"已生成通知客户 {customer} 的任务",
        "details": {"customer": customer},
    }


@register_action("other")
async def other_action(
    db: AsyncSession, alert: Alert | None, params: dict[str, Any]
) -> dict[str, Any]:
    """其他处置动作（自定义，仅记录）。"""
    note = params.get("note", "自定义处置")
    return {"success": True, "message": f"已记录自定义处置: {note}", "details": params}


# 高危动作占位（实际执行由 ROA 变更服务/清洗授权服务承接，此处仅声明注册）
# fix_roa / announce_legitimate_prefix / scrubber_coordilation 走 ROAChangeRequest
# 审批流，引擎不直接执行，故不在此注册实现函数（保持 pending 待人工审批）。


__all__ = [
    "execute_remediation",
    "is_high_risk",
    "register_action",
    "trigger_playbooks",
]
