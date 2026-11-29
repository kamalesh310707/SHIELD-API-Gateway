"""Load & chaos tests: sustained concurrent RPS and upstream failure injection."""

import asyncio
import time
from unittest.mock import AsyncMock, MagicMock

import httpx
import pytest

import shield.proxy.router as router_mod
from shield.config import clear_settings_cache
from shield.main import create_app


@pytest.mark.asyncio
async def test_sustained_concurrent_load(monkeypatch):
    monkeypatch.setenv("SHIELD_SERVICES", "svc1=http://mock-upstream:9000")
    monkeypatch.setenv("SHIELD_MAX_TPS", "10000")
    clear_settings_cache()
    router_mod._rate_limiter = None
    router_mod._cb_registry = None

    mock_resp = httpx.Response(200, json={"ok": True})
    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.is_closed = False
    mock_client.request = AsyncMock(return_value=mock_resp)
    monkeypatch.setattr(router_mod, "get_http_client", lambda: mock_client)

    app = create_app()
    transport = httpx.ASGITransport(app=app)
    latencies: list[float] = []

    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        async def _hit():
            t0 = time.perf_counter()
            r = await client.get("/proxy/items")
            latencies.append((time.perf_counter() - t0) * 1000)
            assert r.status_code == 200

        await asyncio.gather(*[_hit() for _ in range(100)])

    latencies.sort()
    p50 = latencies[len(latencies) // 2]
    p99 = latencies[int(len(latencies) * 0.99)]
    assert len(latencies) == 100
    assert p99 < 2000.0, f"p99 latency too high: {p99:.2f}ms (p50={p50:.2f}ms)"


@pytest.mark.asyncio
async def test_chaos_upstream_failure_trips_circuit_breaker(monkeypatch):
    monkeypatch.setenv("SHIELD_SERVICES", "svc1=http://mock-upstream:9000")
    monkeypatch.setenv("SHIELD_CB_FAILURE_THRESHOLD", "2")
    monkeypatch.setenv("SHIELD_RETRY_MAX_ATTEMPTS", "1")
    clear_settings_cache()
    router_mod._cb_registry = None
    router_mod._rate_limiter = None

    mock_client = MagicMock(spec=httpx.AsyncClient)
    mock_client.is_closed = False
    mock_client.request = AsyncMock(return_value=httpx.Response(503, text="down"))
    monkeypatch.setattr(router_mod, "get_http_client", lambda: mock_client)

    app = create_app()
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r1 = await client.get("/proxy/fail")
        r2 = await client.get("/proxy/fail")
        assert r1.status_code == 503
        assert r2.status_code == 503

        # Circuit should now be OPEN and short-circuit with "no available upstream"
        r3 = await client.get("/proxy/fail")
        assert r3.status_code == 503
        assert r3.json()["error"] == "no available upstream"

        # Reset circuit via admin API and verify recovery
        mock_client.request = AsyncMock(return_value=httpx.Response(200, json={"ok": True}))
        reset = await client.post("/admin/circuits/reset")
        assert reset.status_code == 200
        r4 = await client.get("/proxy/ok")
        assert r4.status_code == 200
