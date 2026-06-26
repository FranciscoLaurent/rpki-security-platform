"""通知集成服务。

提供统一的事件通知能力，支持多种通知渠道：
- Webhook 推送（httpx）
- 邮件（SMTP，aiosmtplib 异步发送）
- 企业协作工具（钉钉/企业微信 markdown webhook）
- 短信（预留，按需接阿里云/腾讯云 SMS API）
- ITSM/SOC 集成（预留）

外部通道配置从 NotificationChannel.config（字段加密）读取，SMTP 全局
配置从 settings 读取。
"""

from __future__ import annotations

from datetime import UTC, datetime
from email.message import EmailMessage
from typing import Any

import httpx
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.core.logging import get_logger
from app.models.detection import Incident
from app.models.forensics import NotificationChannel, NotificationLog

logger = get_logger("app.notification_service")


# Webhook 请求超时（秒）
WEBHOOK_TIMEOUT = 10.0


async def send_webhook(url: str, payload: dict[str, Any]) -> bool:
    """Webhook 推送。

    使用 httpx 向指定 URL 发送 JSON POST 请求。

    Args:
        url: Webhook 目标 URL
        payload: 推送的 JSON 内容

    Returns:
        发送成功返回 True，失败返回 False
    """
    try:
        async with httpx.AsyncClient(timeout=WEBHOOK_TIMEOUT) as client:
            response = await client.post(
                url,
                json=payload,
                headers={"Content-Type": "application/json"},
            )
            if response.status_code < 400:
                logger.info(
                    "Webhook 推送成功",
                    url=url,
                    status_code=response.status_code,
                )
                return True
            logger.warning(
                "Webhook 推送失败",
                url=url,
                status_code=response.status_code,
                response=response.text[:500],
            )
            return False
    except Exception as e:
        logger.exception(
            "Webhook 推送异常",
            url=url,
            error=str(e),
        )
        return False


async def send_email(to: list[str], subject: str, body: str) -> bool:
    """邮件发送（SMTP，aiosmtplib 异步）。

    SMTP 全局配置从 settings 读取（SMTP_HOST/PORT/USER/PASSWORD/FROM/TLS）。
    未配置 SMTP_HOST 时记录告警并返回 False（不再占位返回 True，避免误判已发送）。

    Args:
        to: 收件人邮箱列表
        subject: 邮件主题
        body: 邮件正文

    Returns:
        发送成功返回 True，失败或未配置返回 False
    """
    if not settings.SMTP_HOST:
        logger.warning("邮件发送跳过：未配置 SMTP_HOST", recipients=to, subject=subject)
        return False

    import aiosmtplib  # 延迟导入避免未装时影响其他通道

    msg = EmailMessage()
    msg["From"] = settings.SMTP_FROM or settings.SMTP_USER or "rpki-platform@localhost"
    msg["To"] = ", ".join(to)
    msg["Subject"] = subject
    msg.set_content(body)

    try:
        await aiosmtplib.send(
            msg,
            hostname=settings.SMTP_HOST,
            port=settings.SMTP_PORT,
            username=settings.SMTP_USER,
            password=settings.SMTP_PASSWORD,
            start_tls=settings.SMTP_USE_TLS,
        )
        logger.info("邮件发送成功", recipients=to, subject=subject)
        return True
    except Exception as e:
        logger.exception("邮件发送失败", recipients=to, subject=subject, error=str(e))
        return False


async def send_sms(to: list[str], message: str) -> bool:
    """短信发送（预留，按需接阿里云/腾讯云 SMS API）。

    当前未接入具体 SMS 服务商，返回 False 避免误判已发送。接入时在此
    实现：从 settings 读 SMS 配置，调服务商 API。

    Args:
        to: 收信人手机号列表
        message: 短信内容

    Returns:
        当前恒为 False（未实现）
    """
    logger.info("短信通知未实现（需接入 SMS 服务商）", recipients=to)
    return False


async def send_enterprise_im(
    channel: str, message: str, webhook_url: str | None = None
) -> bool:
    """企业协作工具通知（钉钉/企业微信 markdown webhook）。

    通过各平台自定义机器人 webhook 发送 markdown 消息。webhook_url 从
    NotificationChannel.config.webhook_url 读取（由调用方传入）。

    Args:
        channel: 渠道类型（dingtalk/wechat_work/slack/teams）
        message: 消息内容
        webhook_url: 机器人 webhook URL（None 则返回 False）

    Returns:
        发送成功返回 True
    """
    if not webhook_url:
        logger.warning("企业 IM 通知跳过：未配置 webhook_url", channel=channel)
        return False

    # 各平台消息体格式
    title = "RPKI 安全告警"
    if channel == "dingtalk":
        payload: dict[str, Any] = {
            "msgtype": "markdown",
            "markdown": {"title": title, "text": message},
        }
    elif channel == "wechat_work":
        payload = {
            "msgtype": "markdown",
            "markdown": {"content": message},
        }
    elif channel == "slack":
        payload = {"text": f"*{title}*\n{message}"}
    elif channel == "teams":
        payload = {
            "@type": "MessageCard",
            "title": title,
            "text": message,
        }
    else:
        logger.warning("不支持的企业 IM 渠道", channel=channel)
        return False

    try:
        async with httpx.AsyncClient(timeout=WEBHOOK_TIMEOUT) as client:
            resp = await client.post(webhook_url, json=payload)
            if resp.status_code < 400:
                logger.info("企业 IM 通知成功", channel=channel)
                return True
            logger.warning(
                "企业 IM 通知失败",
                channel=channel,
                status_code=resp.status_code,
                response=resp.text[:500],
            )
            return False
    except Exception as e:
        logger.exception("企业 IM 通知异常", channel=channel, error=str(e))
        return False


async def send_to_itsm(incident: Incident, action: str) -> bool:
    """ITSM/SOC 集成（预留，按需接 ServiceNow/Jira API）。

    当前未接入具体 ITSM 平台，返回 False。接入时在此实现：调 ITSM API
    创建/更新/关闭工单。

    Args:
        incident: 事件对象
        action: 动作类型（create/update/close）

    Returns:
        当前恒为 False（未实现）
    """
    logger.info("ITSM/SOC 集成未实现（需接 ServiceNow/Jira）", incident_id=incident.id, action=action)
    return False


async def notify_incident(
    db: AsyncSession,
    incident_id: int,
    channels: list[str] | None = None,
    title: str | None = None,
    content: str | None = None,
    triggered_by: int | None = None,
) -> dict[str, Any]:
    """统一事件通知入口。

    根据指定渠道列表发送事件通知，记录通知日志。
    若未指定渠道，则查询数据库中所有启用的通知渠道发送。

    Args:
        db: 异步数据库会话
        incident_id: 事件 ID
        channels: 通知渠道列表（为空则查询所有启用渠道）
        title: 通知标题（为空则自动生成）
        content: 通知内容（为空则自动生成）
        triggered_by: 触发人用户 ID（自动触发为空）

    Returns:
        通知结果字典，包含 total_channels/sent_count/failed_count/results/errors
    """
    now = datetime.now(UTC)

    # 查询事件
    incident = await _get_incident(db, incident_id)
    if incident is None:
        return {
            "incident_id": incident_id,
            "total_channels": 0,
            "sent_count": 0,
            "failed_count": 0,
            "results": [],
            "errors": [f"事件 ID {incident_id} 不存在"],
        }

    # 生成通知标题与内容
    notify_title = title or f"[路由安全告警] {incident.title}"
    notify_content = content or _build_incident_content(incident)

    # 确定通知渠道
    channel_list = await _resolve_channels(db, channels)

    if not channel_list:
        logger.warning("无可用的通知渠道", incident_id=incident_id)
        return {
            "incident_id": incident_id,
            "total_channels": 0,
            "sent_count": 0,
            "failed_count": 0,
            "results": [],
            "errors": ["无可用的通知渠道"],
        }

    sent_count = 0
    failed_count = 0
    results: list[dict[str, Any]] = []
    errors: list[str] = []

    for channel in channel_list:
        channel_type = channel.channel_type
        channel_config = channel.config or {}

        try:
            success = await _dispatch_to_channel(
                channel_type,
                channel_config,
                notify_title,
                notify_content,
                incident,
            )

            # 记录通知日志
            log = NotificationLog(
                incident_id=incident_id,
                channel_id=channel.id,
                channel_type=channel_type,
                title=notify_title,
                content=notify_content,
                status="sent" if success else "failed",
                error_message=None if success else "渠道发送失败",
                sent_at=now if success else None,
                triggered_by=triggered_by,
            )
            db.add(log)
            await db.flush()

            if success:
                sent_count += 1
                results.append(
                    {
                        "channel_id": channel.id,
                        "channel_type": channel_type,
                        "status": "sent",
                        "log_id": log.id,
                    }
                )
            else:
                failed_count += 1
                results.append(
                    {
                        "channel_id": channel.id,
                        "channel_type": channel_type,
                        "status": "failed",
                        "log_id": log.id,
                    }
                )
        except Exception as e:
            failed_count += 1
            errors.append(f"渠道 {channel_type}（ID={channel.id}）发送异常：{e}")
            logger.exception(
                "通知渠道发送异常",
                incident_id=incident_id,
                channel_type=channel_type,
                error=str(e),
            )

            # 记录失败日志
            log = NotificationLog(
                incident_id=incident_id,
                channel_id=channel.id,
                channel_type=channel_type,
                title=notify_title,
                content=notify_content,
                status="failed",
                error_message=str(e),
                triggered_by=triggered_by,
            )
            db.add(log)
            await db.flush()

    logger.info(
        "事件通知完成",
        incident_id=incident_id,
        total_channels=len(channel_list),
        sent_count=sent_count,
        failed_count=failed_count,
    )

    return {
        "incident_id": incident_id,
        "total_channels": len(channel_list),
        "sent_count": sent_count,
        "failed_count": failed_count,
        "results": results,
        "errors": errors,
    }


# ──────────────────────────────────────────────
# 渠道分发
# ──────────────────────────────────────────────


async def _dispatch_to_channel(
    channel_type: str,
    config: dict[str, Any],
    title: str,
    content: str,
    incident: Incident,
) -> bool:
    """根据渠道类型分发通知。"""
    if channel_type == "webhook":
        url = config.get("url") or config.get("webhook_url")
        if not url:
            logger.warning("Webhook 渠道未配置 URL", channel_type=channel_type)
            return False
        payload = {
            "title": title,
            "content": content,
            "incident_id": incident.id,
            "severity": incident.severity,
            "status": incident.status,
            "affected_prefixes": incident.affected_prefixes,
            "affected_asns": incident.affected_asns,
            "timestamp": datetime.now(UTC).isoformat(),
        }
        return await send_webhook(url, payload)

    if channel_type == "email":
        recipients = config.get("recipients") or config.get("to") or []
        if isinstance(recipients, str):
            recipients = [r.strip() for r in recipients.split(",") if r.strip()]
        if not recipients:
            logger.warning("邮件渠道未配置收件人", channel_type=channel_type)
            return False
        return await send_email(recipients, title, content)

    if channel_type == "sms":
        recipients = config.get("recipients") or config.get("to") or []
        if isinstance(recipients, str):
            recipients = [r.strip() for r in recipients.split(",") if r.strip()]
        if not recipients:
            logger.warning("短信渠道未配置收信人", channel_type=channel_type)
            return False
        return await send_sms(recipients, content)

    if channel_type in ("wechat_work", "dingtalk", "slack", "teams"):
        webhook_url = config.get("webhook_url") or config.get("url")
        return await send_enterprise_im(channel_type, f"{title}\n{content}", webhook_url)

    if channel_type in ("itsm", "soc"):
        return await send_to_itsm(incident, "notify")

    logger.warning("不支持的通知渠道类型", channel_type=channel_type)
    return False


# ──────────────────────────────────────────────
# 辅助函数
# ──────────────────────────────────────────────


async def _get_incident(db: AsyncSession, incident_id: int) -> Incident | None:
    """获取事件。"""
    stmt = select(Incident).where(Incident.id == incident_id)
    result = await db.execute(stmt)
    return result.scalar_one_or_none()


async def _resolve_channels(
    db: AsyncSession, channels: list[str] | None
) -> list[NotificationChannel]:
    """解析通知渠道列表。

    若指定渠道类型列表，则查询匹配的启用渠道；
    否则查询所有启用的通知渠道。
    """
    stmt = select(NotificationChannel).where(NotificationChannel.enabled.is_(True))
    if channels:
        stmt = stmt.where(NotificationChannel.channel_type.in_(channels))
    result = await db.execute(stmt)
    return list(result.scalars().all())


def _build_incident_content(incident: Incident) -> str:
    """根据事件信息构建通知内容。"""
    parts: list[str] = []
    parts.append(f"事件 ID：{incident.id}")
    parts.append(f"事件标题：{incident.title}")
    parts.append(f"严重等级：{incident.severity}")
    parts.append(f"状态：{incident.status}")
    if incident.description:
        parts.append(f"描述：{incident.description}")
    if incident.affected_prefixes:
        parts.append(f"受影响前缀：{', '.join(incident.affected_prefixes)}")
    if incident.affected_asns:
        parts.append(f"受影响 ASN：{', '.join(f'AS{asn}' for asn in incident.affected_asns)}")
    if incident.first_seen_at:
        parts.append(f"首次发现：{incident.first_seen_at.isoformat()}")
    return "\n".join(parts)


__all__ = [
    "notify_incident",
    "send_email",
    "send_enterprise_im",
    "send_sms",
    "send_to_itsm",
    "send_webhook",
]
