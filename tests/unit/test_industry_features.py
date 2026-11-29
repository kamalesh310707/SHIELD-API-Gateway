"""Unit tests for industry-grade features (JWT, Redis CB, WAF, Audit, Tracing, K8s)."""

import time
from unittest.mock import MagicMock

from shield.observability.tracing import Tracer, parse_traceparent
from shield.proxy.discovery import parse_endpoints_payload
from shield.resilience.circuit_breaker import RedisCircuitBreaker, State
from shield.security.audit import AuditLogger
from shield.security.jwt_auth import JWTAuth, encode_hs256_jwt
from shield.security.waf import WAF


def test_jwt_hs256_valid_and_invalid():
    secret = "super-secret-key"
    auth = JWTAuth(enabled=True, secret=secret, issuer="shield", audience="api")

    valid_tok = encode_hs256_jwt(
        {"sub": "u1", "iss": "shield", "aud": "api", "exp": time.time() + 60},
        secret,
    )
    res = auth.verify_token(valid_tok)
    assert res.valid is True
    assert res.claims["sub"] == "u1"

    expired_tok = encode_hs256_jwt(
        {"sub": "u1", "iss": "shield", "aud": "api", "exp": time.time() - 10},
        secret,
    )
    assert auth.verify_token(expired_tok).valid is False
    assert auth.verify_token(expired_tok).error == "token_expired"

    wrong_sig = encode_hs256_jwt(
        {"sub": "u1", "iss": "shield", "aud": "api", "exp": time.time() + 60},
        "wrong-secret",
    )
    assert auth.verify_token(wrong_sig).valid is False
    assert auth.verify_token(wrong_sig).error == "invalid_signature"

    bad_iss = encode_hs256_jwt(
        {"sub": "u1", "iss": "other", "aud": "api", "exp": time.time() + 60},
        secret,
    )
    assert auth.verify_token(bad_iss).error == "invalid_issuer"


def test_waf_ip_lists_and_json_and_regex():
    waf = WAF(
        enabled=True,
        custom_rules=["regex:eval\\(.*\\)", "forbidden_token"],
        ip_allowlist=["10.0.0.0/8"],
        ip_denylist=["10.0.0.99"],
    )

    blocked, reason = waf.inspect_request("/ok", {}, client_ip="192.168.1.5")
    assert blocked is True
    assert reason == "ip_not_in_allowlist"

    blocked, reason = waf.inspect_request("/ok", {}, client_ip="10.0.0.99")
    assert blocked is True
    assert reason == "ip_denylisted"

    blocked, reason = waf.inspect_request(
        "/api",
        {},
        raw_body='{"user": {"bio": "eval(malicious)"}}',
        content_type="application/json",
        client_ip="10.0.0.5",
    )
    assert blocked is True
    assert reason == "regex:eval\\(.*\\)"

    blocked, reason = waf.inspect_request(
        "/api",
        {},
        raw_body='{"user": {"name": "alice"}}',
        content_type="application/json",
        client_ip="10.0.0.5",
    )
    assert blocked is False
    assert reason is None


def test_redis_circuit_breaker_transitions():
    store: dict[str, dict[str, str]] = {}
    mock_redis = MagicMock()

    def hgetall(key):
        return dict(store.get(key, {}))

    def hset(key, field=None, value=None, mapping=None):
        bucket = store.setdefault(key, {})
        if mapping:
            for k, v in mapping.items():
                bucket[k] = str(v)
        elif field is not None:
            bucket[field] = str(value)

    mock_redis.hgetall.side_effect = hgetall
    mock_redis.hset.side_effect = hset

    cb = RedisCircuitBreaker(
        mock_redis, name="svc1", failure_threshold=2, recovery_timeout=0.05
    )
    assert cb.allow() is True
    cb.record_failure()
    assert cb.state == State.CLOSED
    cb.record_failure()
    assert cb.state == State.OPEN
    assert cb.allow() is False

    time.sleep(0.06)
    assert cb.allow() is True
    assert cb.state == State.HALF_OPEN
    cb.record_success()
    assert cb.state == State.CLOSED


def test_audit_logger():
    audit = AuditLogger(enabled=True, max_events=50)
    audit.record(category="admin", action="set_lb", outcome="changed", client_ip="127.0.0.1")
    audit.record(category="security", action="waf_blocked", outcome="blocked", client_ip="1.2.3.4")

    assert len(audit.recent()) == 2
    assert len(audit.recent(category="security")) == 1
    assert audit.recent(category="security")[0]["action"] == "waf_blocked"


def test_tracer_w3c_propagation():
    tracer = Tracer(enabled=True)
    incoming_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"
    with tracer.start_span("test", incoming_traceparent=incoming_tp) as span:
        assert span.trace_id == "4bf92f3577b34da6a3ce929d0e0e4736"
        assert span.parent_span_id == "00f067aa0ba902b7"
        tid, sid = parse_traceparent(span.traceparent)
        assert tid == span.trace_id
        assert sid == span.span_id


def test_k8s_endpoints_parser():
    payload = {
        "subsets": [
            {
                "addresses": [{"ip": "10.1.0.1"}, {"ip": "10.1.0.2"}],
                "ports": [{"port": 9000}],
            }
        ]
    }
    targets = parse_endpoints_payload(payload, service_name="orders")
    assert targets == {
        "orders-1": "http://10.1.0.1:9000",
        "orders-2": "http://10.1.0.2:9000",
    }
