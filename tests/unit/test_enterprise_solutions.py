"""Tests for enterprise solutions: routing, per-key rate limiting, RBAC keys, health checks, sync."""

from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest
from fastapi.testclient import TestClient

import shield.proxy.router as router_mod
from shield.config import clear_settings_cache
from shield.main import create_app
from shield.proxy.health_checker import ActiveHealthChecker
from shield.proxy.routes import RouteTable
from shield.proxy.state_sync import ControlPlaneSync
from shield.security.auth import APIKeyAuth
from shield.security.rate_limit import RateLimiter


def test_route_table_longest_prefix_and_strip():
    rt = RouteTable("/users=u1,u2;/users/v2=u3:strip;/orders=o1")
    r1 = rt.match("users/123")
    assert r1 is not None
    assert r1.services == ["u1", "u2"]
    assert rt.rewrite_path("users/123", r1) == "users/123"

    r2 = rt.match("users/v2/profile")
    assert r2 is not None
    assert r2.services == ["u3"]
    assert rt.rewrite_path("users/v2/profile", r2) == "profile"

    assert rt.match("unknown/path") is None


def test_per_key_rate_limiter_isolation():
    rl = RateLimiter(max_tps=2)
    assert rl.allow("ip:1.1.1.1") is True
    assert rl.allow("ip:1.1.1.1") is True
    assert rl.allow("ip:1.1.1.1") is False
    # Different client key is unaffected
    assert rl.allow("ip:2.2.2.2") is True


def test_rbac_api_key_scopes():
    auth = APIKeyAuth(keys=["adm-key:admin", "prx-key:proxy"])
    assert auth.verify_scope("adm-key", "proxy") is True
    assert auth.verify_scope("adm-key", "admin") is True
    assert auth.verify_scope("prx-key", "proxy") is True
    assert auth.verify_scope("prx-key", "admin") is False


@pytest.mark.asyncio
async def test_active_health_checker():
    services = {"good": "http://good:8000", "bad": "http://bad:8000"}
    hc = ActiveHealthChecker(services_fn=lambda: services, path="/health")

    async def fake_get(url):
        if "good" in url:
            return httpx.Response(200)
        raise httpx.ConnectError("down")

    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.get = AsyncMock(side_effect=fake_get)
    status = await hc.probe_once(client=mock_client)
    assert status == {"good": True, "bad": False}
    assert hc.is_healthy("good") is True
    assert hc.is_healthy("bad") is False


def test_control_plane_sync_roundtrip():
    bucket: dict[str, str] = {}
    mock_redis = MagicMock()
    mock_redis.hset.side_effect = lambda k, f, v: bucket.__setitem__(f, v)
    mock_redis.hgetall.side_effect = lambda k: dict(bucket)

    sync = ControlPlaneSync(redis_client=mock_redis)
    sync.publish({"lb_algorithm": "round_robin", "max_tps": 500})
    fetched = sync.fetch()
    assert fetched == {"lb_algorithm": "round_robin", "max_tps": 500}


def test_scoped_proxy_key_forbidden_on_admin(monkeypatch):
    monkeypatch.setenv("SHIELD_API_KEYS", "adm:admin,prx:proxy")
    monkeypatch.setenv("SHIELD_ADMIN_AUTH_REQUIRED", "true")
    clear_settings_cache()
    router_mod._auth = None
    client = TestClient(create_app())

    r_forbidden = client.get("/admin/config", headers={"X-API-Key": "prx"})
    assert r_forbidden.status_code == 403

    r_ok = client.post(
        "/admin/routes",
        json={"routes": [{"prefix": "/api", "services": ["service1"], "strip_prefix": True}]},
        headers={"X-API-Key": "adm"},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["routes"][0]["prefix"] == "/api"

    monkeypatch.delenv("SHIELD_API_KEYS", raising=False)
    clear_settings_cache()
    router_mod._auth = None
