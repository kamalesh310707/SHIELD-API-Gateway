"""
Prometheus metrics for S.H.I.E.L.D.
"""

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)

# Request counters
REQUESTS_TOTAL = Counter(
    "shield_requests_total",
    "Total requests handled by the gateway",
    ["status"],  # success | failure | throttled | blocked
)

UPSTREAM_REQUESTS = Counter(
    "shield_upstream_requests_total",
    "Requests sent to upstreams",
    ["upstream", "result"],  # result: success | error | timeout
)

# Latency
REQUEST_LATENCY = Histogram(
    "shield_request_duration_seconds",
    "Request latency in seconds",
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0),
)

# Gauges
ACTIVE_CONNECTIONS = Gauge(
    "shield_active_connections",
    "Current active connections per upstream",
    ["upstream"],
)

CIRCUIT_STATE = Gauge(
    "shield_circuit_state",
    "Circuit breaker state (0=CLOSED, 1=HALF_OPEN, 2=OPEN)",
    ["upstream"],
)

RATE_LIMIT_THROTTLED = Counter(
    "shield_rate_limit_throttled_total",
    "Requests rejected by rate limiter",
)

WAF_BLOCKED = Counter(
    "shield_waf_blocked_total",
    "Requests blocked by WAF",
)


def metrics_response() -> tuple[bytes, str]:
    return generate_latest(), CONTENT_TYPE_LATEST
