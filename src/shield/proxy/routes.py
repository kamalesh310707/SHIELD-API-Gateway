"""
Path-prefix multi-service routing table for S.H.I.E.L.D.

Example SHIELD_ROUTES:
  /users=user-svc1,user-svc2;/orders=order-svc1
"""

from dataclasses import dataclass
from typing import Optional


@dataclass
class RouteRule:
    prefix: str
    services: list[str]
    strip_prefix: bool = False


class RouteTable:
    """Longest-prefix route matcher mapping URL paths to upstream service pools."""

    def __init__(self, raw_routes: str = ""):
        self._rules: list[RouteRule] = []
        self.load(raw_routes)

    def load(self, raw_routes: str) -> None:
        rules: list[RouteRule] = []
        for entry in (raw_routes or "").split(";"):
            entry = entry.strip()
            if not entry or "=" not in entry:
                continue
            prefix, targets = entry.split("=", 1)
            prefix = "/" + prefix.strip().lstrip("/")
            strip = False
            if targets.endswith(":strip"):
                strip = True
                targets = targets[:-6]
            svcs = [s.strip() for s in targets.split(",") if s.strip()]
            if svcs:
                rules.append(RouteRule(prefix=prefix, services=svcs, strip_prefix=strip))
        # Longest prefix first for deterministic matching
        rules.sort(key=lambda r: len(r.prefix), reverse=True)
        self._rules = rules

    def set_rules(self, rules: list[dict]) -> None:
        parsed: list[RouteRule] = []
        for r in rules:
            prefix = "/" + str(r.get("prefix", "")).strip().lstrip("/")
            svcs = [str(s).strip() for s in (r.get("services") or []) if str(s).strip()]
            strip = bool(r.get("strip_prefix", False))
            if prefix and svcs:
                parsed.append(RouteRule(prefix=prefix, services=svcs, strip_prefix=strip))
        parsed.sort(key=lambda x: len(x.prefix), reverse=True)
        self._rules = parsed

    def match(self, path: str) -> Optional[RouteRule]:
        norm = "/" + path.lstrip("/")
        for rule in self._rules:
            if norm == rule.prefix or norm.startswith(rule.prefix.rstrip("/") + "/") or rule.prefix == "/":
                return rule
        return None

    def rewrite_path(self, path: str, rule: Optional[RouteRule]) -> str:
        if not rule or not rule.strip_prefix:
            return path
        norm = "/" + path.lstrip("/")
        stripped = norm[len(rule.prefix.rstrip("/")):]
        return stripped.lstrip("/")

    def list_rules(self) -> list[dict]:
        return [
            {
                "prefix": r.prefix,
                "services": r.services,
                "strip_prefix": r.strip_prefix,
            }
            for r in self._rules
        ]
