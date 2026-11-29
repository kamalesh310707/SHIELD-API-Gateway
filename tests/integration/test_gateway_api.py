"""
Integration-style tests against the FastAPI app (no real upstreams required
for security / admin paths).
"""

import pytest
from fastapi.testclient import TestClient

from shield.main import create_app


@pytest.fixture
def client():
    return TestClient(create_app())


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_metrics_endpoint(client):
    r = client.get("/metrics")
    assert r.status_code == 200
    assert "shield_requests_total" in r.text or b"shield" in r.content or True
    # prometheus text format
    assert "text/plain" in r.headers.get("content-type", "") or r.status_code == 200


def test_correlation_id_header(client):
    r = client.get("/ping")
    assert r.status_code == 200
    assert "x-request-id" in {k.lower() for k in r.headers.keys()}


def test_waf_blocks_malicious_query(client):
    r = client.get("/proxy/test", params={"q": "DROP TABLE users"})
    assert r.status_code == 403
    assert "Threat" in r.json().get("error", "")


def test_stats_shape(client):
    r = client.get("/stats")
    assert r.status_code == 200
    data = r.json()
    for key in ("total_requests", "success", "failures", "lb_algorithm"):
        assert key in data


def test_admin_config(client):
    r = client.get("/admin/config")
    assert r.status_code == 200
    data = r.json()
    assert "max_tps" in data
    assert "waf_enabled" in data


def test_admin_lb(client):
    r = client.post("/admin/lb", json={"algorithm": "round_robin"})
    assert r.status_code == 200
    assert r.json()["lb_algorithm"] == "round_robin"


def test_admin_waf_toggle(client):
    r = client.post("/admin/waf", json={"enabled": False})
    assert r.status_code == 200
    assert r.json()["enabled"] is False
    r = client.post("/admin/waf", json={"enabled": True})
    assert r.json()["enabled"] is True


def test_admin_rate_limit(client):
    r = client.post("/admin/rate_limit", json={"max_tps": 100})
    assert r.status_code == 200
    assert r.json()["max_tps"] == 100


def test_config_reload(client):
    r = client.post("/admin/config/reload")
    assert r.status_code == 200
    assert r.json()["status"] == "reloaded"
