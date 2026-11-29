"""
API Key authentication with RBAC scope support for S.H.I.E.L.D.

When SHIELD_API_KEYS is empty, auth is disabled (open mode).
Supports:
  - Plain keys: `key1,key2` (granted full `admin` + `proxy` access for compatibility)
  - Scoped keys: `key1:admin,key2:proxy` (`admin` implies `proxy`)
  - Constant-time SHA-256 digest comparison
"""

import hashlib
import hmac
from typing import Optional

from fastapi import Request
from fastapi.responses import JSONResponse


def _digest(key: str) -> bytes:
    return hashlib.sha256(key.encode("utf-8")).digest()


class APIKeyAuth:
    def __init__(self, keys: list[str] | None = None, enabled: bool | None = None):
        self._key_scopes: list[tuple[bytes, str]] = []
        self.keys: set[str] = set()
        self.set_keys(keys or [])
        if enabled is not None:
            self.enabled = enabled

    def set_keys(self, keys: list[str]) -> None:
        self._key_scopes = []
        raw_keys: set[str] = set()
        for entry in keys:
            entry = entry.strip()
            if not entry:
                continue
            if ":" in entry:
                raw_key, scope = entry.rsplit(":", 1)
                raw_key = raw_key.strip()
                scope = scope.strip().lower() or "admin"
            else:
                raw_key = entry
                scope = "admin"
            if raw_key:
                raw_keys.add(raw_key)
                self._key_scopes.append((_digest(raw_key), scope))
        self.keys = raw_keys
        self.enabled = bool(self._key_scopes)

    def extract_key(self, request: Request) -> Optional[str]:
        key = request.headers.get("x-api-key")
        if key:
            return key.strip()
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return None

    def verify_scope(self, key: str, required_scope: str = "proxy") -> bool:
        candidate = _digest(key)
        for stored_digest, scope in self._key_scopes:
            if hmac.compare_digest(candidate, stored_digest):
                if scope == "admin":
                    return True
                return scope == required_scope
        return False

    def verify(self, request: Request, required_scope: str = "proxy") -> bool:
        """Return True if request is allowed for the required scope."""
        if not self.enabled:
            return True
        key = self.extract_key(request)
        if not key:
            return False
        return self.verify_scope(key, required_scope=required_scope)

    def unauthorized_response(self, message: str = "Valid API key required") -> JSONResponse:
        return JSONResponse(
            {"error": "unauthorized", "message": message},
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
        )

    def forbidden_response(self, message: str = "Insufficient API key scope") -> JSONResponse:
        return JSONResponse(
            {"error": "forbidden", "message": message},
            status_code=403,
        )

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "keys_configured": len(self._key_scopes),
        }
