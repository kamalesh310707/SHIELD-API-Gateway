"""Unit tests for API key auth."""

from unittest.mock import MagicMock

from shield.security.auth import APIKeyAuth


def _req(headers: dict):
    r = MagicMock()
    r.headers = headers
    return r


def test_auth_disabled_when_no_keys():
    auth = APIKeyAuth(keys=[])
    assert auth.enabled is False
    assert auth.verify(_req({})) is True


def test_auth_requires_key():
    auth = APIKeyAuth(keys=["secret"])
    assert auth.enabled is True
    assert auth.verify(_req({})) is False


def test_auth_accepts_x_api_key():
    auth = APIKeyAuth(keys=["secret"])
    assert auth.verify(_req({"x-api-key": "secret"})) is True
    assert auth.verify(_req({"x-api-key": "wrong"})) is False


def test_auth_accepts_bearer():
    auth = APIKeyAuth(keys=["secret"])
    assert auth.verify(_req({"authorization": "Bearer secret"})) is True
    assert auth.verify(_req({"authorization": "Bearer wrong"})) is False
