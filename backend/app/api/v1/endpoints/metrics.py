"""Prometheus 指标端点。

暴露 ``/metrics`` 供 Prometheus 抓取。关键指标：

- ``rpki_bgp_events_total``：BGP 事件计数（按 source）
- ``rpki_alerts_total``：告警计数（按 type/severity）
- ``rpki_detection_duration_seconds``：检测器执行耗时直方图
- ``rpki_rrdp_sync_duration_seconds``：RRDP 同步耗时
- ``rpki_rtr_sessions``：RTR 活跃会话数（gauge）
- ``rpki_kafka_consumer_lag``：Kafka 消费 lag（gauge）
- ``rpki_http_request_duration_seconds``：API 请求耗时

业务代码通过 :mod:`app.core.metrics_registry` 的 Counter/Histogram 记录。
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Response

from app.api.deps import require_permissions
from app.core.metrics_registry import generate_latest

router = APIRouter()

METRICS_READ = "metrics:read"


@router.get("/metrics")
async def metrics(
    _: object = Depends(require_permissions(METRICS_READ)),
) -> Response:
    """Prometheus 指标抓取端点。"""
    data = generate_latest()
    return Response(content=data, media_type="text/plain; version=0.0.4; charset=utf-8")
