"""Integration tests for admin API protection, WAF rules, and audit logging."""

import pytest
from fastapi.testclient import TestClient

import shield.proxy.router as router_mod
from shield.config import clear_settings_cache
from shield.main import create_app


@pytest.fixture
def authed_client(monkeypatch):
    monkeypatch.setenv("SHIELD_API_KEYS", "admin-secret-key")
    monkeypatch.setenv("SHIELD_ADMIN_AUTH_REQUIRED", "true")
    clear_settings_cache()
    router_mod._auth = None
    router_mod._audit = None
    app = create_app()
    yield TestClient(app)
    monkeypatch.delenv("SHIELD_API_KEYS", raising=False)
    clear_settings_cache()
    router_mod._auth = None


def test_admin_endpoints_require_api_key(authed_client):
    assert authed_client.get("/admin/config").status_code == 401
    assert authed_client.post("/admin/lb", json={"algorithm": "random"}).status_code == 401
    assert authed_client.get("/admin/audit").status_code == 401

    headers = {"X-API-Key": "admin-secret-key"}
    r = authed_client.get("/admin/config", headers=headers)
    assert r.status_code == 200
    assert r.json()["app_version"] == "1.0.0"

    r2 = authed_client.post("/admin/lb", json={"algorithm": "random"}, headers=headers)
    assert r2.status_code == 200

    audit = authed_client.get("/admin/audit", headers=headers)
    assert audit.status_code == 200
    actions = [e["action"] for e in audit.json()["events"]]
    assert "set_lb_algorithm" in actions
    assert "admin_auth_failed" in actions
