"""Basic health endpoint tests."""

import pytest
from fastapi.testclient import TestClient

from shield.main import create_app


@pytest.fixture
def client():
    app = create_app()
    return TestClient(app)


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    data = r.json()
    assert data["status"] == "ok"
    assert data["service"] == "S.H.I.E.L.D"


def test_ping(client):
    r = client.get("/ping")
    assert r.status_code == 200
    assert r.json()["pong"] is True


def test_ready(client):
    r = client.get("/ready")
    assert r.status_code == 200
    assert r.json()["status"] == "ready"
