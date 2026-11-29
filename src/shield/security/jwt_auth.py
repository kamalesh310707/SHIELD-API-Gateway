"""
JWT / OIDC authentication for S.H.I.E.L.D.

Supports HS256 natively using Python's standard library (zero extra deps),
with optional PyJWT support for RS256 / OIDC public keys when installed.
"""

import base64
import hashlib
import hmac
import json
import time
from dataclasses import dataclass

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def encode_hs256_jwt(payload: dict, secret: str) -> str:
    """Create a signed HS256 JWT (useful for testing and local tokens)."""
    header = {"alg": "HS256", "typ": "JWT"}
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(secret.encode("utf-8"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


@dataclass
class JWTVerificationResult:
    valid: bool
    claims: dict | None = None
    error: str | None = None


class JWTAuth:
    """Validates Bearer JWT tokens against configured secret/issuer/audience."""

    def __init__(
        self,
        enabled: bool = False,
        secret: str = "",
        issuer: str | None = None,
        audience: str | None = None,
        algorithms: list[str] | None = None,
        jwks_url: str | None = None,
        jwks_ttl: float = 300.0,
    ):
        self.enabled = enabled and (bool(secret) or bool(jwks_url))
        self.secret = secret
        self.issuer = issuer
        self.audience = audience
        self.algorithms = algorithms or ["HS256"]
        self.jwks_url = jwks_url
        self.jwks_ttl = jwks_ttl
        self._jwks_keys: dict[str, dict] = {}
        self._jwks_fetched_at: float = 0.0

    async def refresh_jwks_async(self, client: httpx.AsyncClient | None = None) -> None:
        if not self.jwks_url:
            return
        if time.time() - self._jwks_fetched_at < self.jwks_ttl and self._jwks_keys:
            return
        own = client is None
        if own:
            client = httpx.AsyncClient(timeout=5.0)
        try:
            resp = await client.get(self.jwks_url)
            if resp.status_code == 200:
                data = resp.json()
                keys = {k["kid"]: k for k in data.get("keys", []) if "kid" in k}
                if keys:
                    self._jwks_keys = keys
                    self._jwks_fetched_at = time.time()
        except Exception:
            pass
        finally:
            if own:
                await client.aclose()

    async def verify_async(self, request: Request) -> JWTVerificationResult:
        if not self.enabled:
            return JWTVerificationResult(valid=True, claims={})
        if self.jwks_url:
            await self.refresh_jwks_async()
        return self.verify(request)

    def extract_bearer(self, request: Request) -> str | None:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return None

    def verify_token(self, token: str) -> JWTVerificationResult:
        if not self.enabled:
            return JWTVerificationResult(valid=True, claims={})

        parts = token.split(".")
        if len(parts) != 3:
            return JWTVerificationResult(valid=False, error="malformed_token")

        h_b64, p_b64, s_b64 = parts
        try:
            header = json.loads(_b64url_decode(h_b64))
            claims = json.loads(_b64url_decode(p_b64))
            sig = _b64url_decode(s_b64)
        except Exception:
            return JWTVerificationResult(valid=False, error="invalid_encoding")

        alg = header.get("alg", "")
        if alg not in self.algorithms:
            return JWTVerificationResult(valid=False, error="unsupported_algorithm")

        if alg == "HS256":
            signing_input = f"{h_b64}.{p_b64}".encode("ascii")
            expected = hmac.new(
                self.secret.encode("utf-8"), signing_input, hashlib.sha256
            ).digest()
            if not hmac.compare_digest(sig, expected):
                return JWTVerificationResult(valid=False, error="invalid_signature")
        else:
            # Delegate non-HS256 algorithms (e.g. RS256) to PyJWT if available
            try:
                import jwt as pyjwt  # type: ignore
                claims = pyjwt.decode(
                    token,
                    self.secret,
                    algorithms=self.algorithms,
                    issuer=self.issuer,
                    audience=self.audience,
                )
                return JWTVerificationResult(valid=True, claims=claims)
            except ImportError:
                return JWTVerificationResult(valid=False, error="unsupported_algorithm")
            except Exception as exc:
                return JWTVerificationResult(valid=False, error=str(exc))

        now = time.time()
        if "exp" in claims:
            try:
                if float(claims["exp"]) < now:
                    return JWTVerificationResult(valid=False, error="token_expired")
            except (TypeError, ValueError):
                return JWTVerificationResult(valid=False, error="invalid_exp")

        if "nbf" in claims:
            try:
                if float(claims["nbf"]) > now:
                    return JWTVerificationResult(valid=False, error="token_not_active")
            except (TypeError, ValueError):
                return JWTVerificationResult(valid=False, error="invalid_nbf")

        if self.issuer and claims.get("iss") != self.issuer:
            return JWTVerificationResult(valid=False, error="invalid_issuer")

        if self.audience:
            aud = claims.get("aud")
            if isinstance(aud, list):
                if self.audience not in aud:
                    return JWTVerificationResult(valid=False, error="invalid_audience")
            elif aud != self.audience:
                return JWTVerificationResult(valid=False, error="invalid_audience")

        return JWTVerificationResult(valid=True, claims=claims)

    def verify(self, request: Request) -> JWTVerificationResult:
        if not self.enabled:
            return JWTVerificationResult(valid=True, claims={})
        token = self.extract_bearer(request)
        if not token:
            return JWTVerificationResult(valid=False, error="missing_token")
        return self.verify_token(token)

    def unauthorized_response(self, reason: str = "Valid JWT required") -> JSONResponse:
        return JSONResponse(
            {"error": "unauthorized", "message": reason},
            status_code=401,
            headers={"WWW-Authenticate": "Bearer"},
        )

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "algorithms": self.algorithms,
            "issuer": self.issuer,
            "audience": self.audience,
        }
