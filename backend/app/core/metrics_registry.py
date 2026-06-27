"""Prometheus 指标注册表。

统一定义平台所有 Prometheus 指标，供业务代码记录。使用 prometheus_client
（已在 requirements）。

用法::

    from app.core.metrics_registry import bgp_events_total, detection_duration

    bgp_events_total.labels(source="ris_live").inc()
    with detection_duration.labels(detector="hijack").time():
        ...
"""

from __future__ import annotations

from prometheus_client import CollectorRegistry, Counter, Gauge, Histogram, generate_latest

# 使用独立 Registry（避免与默认注册冲突，便于测试隔离）
REGISTRY = CollectorRegistry()

# ──────────────────────────────────────────────
# BGP 采集
# ──────────────────────────────────────────────

bgp_events_total = Counter(
    "rpki_bgp_events_total",
    "BGP 事件总数",
    ["source"],  # ris_live / routeviews / bmp / device
    registry=REGISTRY,
)

# ──────────────────────────────────────────────
# 告警
# ──────────────────────────────────────────────

alerts_total = Counter(
    "rpki_alerts_total",
    "告警总数",
    ["alert_type", "severity"],
    registry=REGISTRY,
)

alerts_by_status = Gauge(
    "rpki_alerts_by_status",
    "按状态统计的当前告警数",
    ["status"],
    registry=REGISTRY,
)

# ──────────────────────────────────────────────
# 检测器
# ──────────────────────────────────────────────

detection_duration = Histogram(
    "rpki_detection_duration_seconds",
    "检测器执行耗时",
    ["detector"],
    buckets=(0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1, 5),
    registry=REGISTRY,
)

detections_total = Counter(
    "rpki_detections_total",
    "检测执行总数",
    ["detector", "result"],  # result: detected / not_detected
    registry=REGISTRY,
)

# ──────────────────────────────────────────────
# RPKI 同步
# ──────────────────────────────────────────────

rrdp_sync_duration = Histogram(
    "rpki_rrdp_sync_duration_seconds",
    "RRDP 同步耗时",
    ["repository", "result"],  # result: success / failed
    buckets=(1, 5, 10, 30, 60, 300),
    registry=REGISTRY,
)

vrp_count = Gauge(
    "rpki_vrp_count",
    "当前 VRP 总数",
    ["trust_anchor"],
    registry=REGISTRY,
)

# ──────────────────────────────────────────────
# RTR
# ──────────────────────────────────────────────

rtr_sessions = Gauge(
    "rpki_rtr_sessions",
    "RTR 活跃客户端会话数",
    ["server_id"],
    registry=REGISTRY,
)

# ──────────────────────────────────────────────
# Kafka
# ──────────────────────────────────────────────

kafka_consumer_lag = Gauge(
    "rpki_kafka_consumer_lag",
    "Kafka 消费者 lag（未消费消息数）",
    ["topic", "group"],
    registry=REGISTRY,
)

# ──────────────────────────────────────────────
# CA 下发
# ──────────────────────────────────────────────

ca_publish_total = Counter(
    "rpki_ca_publish_total",
    "CA ROA 下发总数",
    ["ca_connection", "result"],  # success / failed
    registry=REGISTRY,
)

# ──────────────────────────────────────────────
# API 请求（由中间件记录）
# ──────────────────────────────────────────────

http_requests_total = Counter(
    "rpki_http_requests_total",
    "HTTP 请求总数",
    ["method", "endpoint", "status"],
    registry=REGISTRY,
)

http_request_duration = Histogram(
    "rpki_http_request_duration_seconds",
    "HTTP 请求耗时",
    ["method", "endpoint"],
    buckets=(0.01, 0.05, 0.1, 0.5, 1, 5),
    registry=REGISTRY,
)


__all__ = [
    "REGISTRY",
    "alerts_by_status",
    "alerts_total",
    "bgp_events_total",
    "ca_publish_total",
    "detection_duration",
    "detections_total",
    "generate_latest",
    "http_request_duration",
    "http_requests_total",
    "kafka_consumer_lag",
    "rrdp_sync_duration",
    "rtr_sessions",
    "vrp_count",
]
