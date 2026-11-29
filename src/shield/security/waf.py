"""
Richer WAF for S.H.I.E.L.D.

Supports:
  - Signature-based detection (SQLi, XSS, path traversal, command injection)
  - Custom substring and regex rules (`regex:<pattern>`)
  - Structured JSON body value extraction
  - IP allowlist and denylist with CIDR support
"""

import ipaddress
import json
import re
from typing import Any

DEFAULT_PATTERNS = [
    "drop table",
    "union select",
    "select * from",
    "../",
    "..\\",
    "<script",
    "javascript:",
    "onerror=",
    "onload=",
    "or 1=1",
    "' or '",
    "; --",
    "xp_cmdshell",
    "waitfor delay",
    "information_schema",
    "/etc/passwd",
    "cmd.exe",
    "powershell",
]


def _parse_networks(entries: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for entry in entries:
        entry = entry.strip()
        if not entry:
            continue
        try:
            nets.append(ipaddress.ip_network(entry, strict=False))
        except ValueError:
            continue
    return nets


def _extract_body_values(raw_body: str, content_type: str = "") -> str:
    """Extract searchable text from JSON or plain bodies."""
    if not raw_body:
        return ""
    if "json" in content_type.lower() or raw_body.lstrip().startswith(("{", "[")):
        try:
            parsed = json.loads(raw_body)
            values: list[str] = []

            def _walk(node: Any) -> None:
                if isinstance(node, dict):
                    for k, v in node.items():
                        values.append(str(k))
                        _walk(v)
                elif isinstance(node, list):
                    for item in node:
                        _walk(item)
                elif node is not None:
                    values.append(str(node))

            _walk(parsed)
            return " ".join(values)
        except Exception:
            pass
    return raw_body


class WAF:
    def __init__(
        self,
        patterns: list[str] | None = None,
        enabled: bool = True,
        custom_rules: list[str] | None = None,
        ip_allowlist: list[str] | None = None,
        ip_denylist: list[str] | None = None,
    ):
        self.enabled = enabled
        self.patterns = [p.lower() for p in (patterns or DEFAULT_PATTERNS)]
        self.custom_rules: list[str] = []
        self._compiled_regex: list[tuple[str, re.Pattern]] = []
        self.set_custom_rules(custom_rules or [])
        self.allowlist_raw = list(ip_allowlist or [])
        self.denylist_raw = list(ip_denylist or [])
        self._allow_nets = _parse_networks(self.allowlist_raw)
        self._deny_nets = _parse_networks(self.denylist_raw)
        self.blocked = 0

    def set_enabled(self, enabled: bool) -> None:
        self.enabled = enabled

    def set_custom_rules(self, rules: list[str]) -> None:
        self.custom_rules = [r.strip() for r in rules if r and r.strip()]
        self._compiled_regex = []
        for rule in self.custom_rules:
            if rule.lower().startswith("regex:"):
                expr = rule[6:]
                try:
                    self._compiled_regex.append((rule, re.compile(expr, re.IGNORECASE)))
                except re.error:
                    continue

    def set_ip_lists(
        self,
        allowlist: list[str] | None = None,
        denylist: list[str] | None = None,
    ) -> None:
        if allowlist is not None:
            self.allowlist_raw = list(allowlist)
            self._allow_nets = _parse_networks(self.allowlist_raw)
        if denylist is not None:
            self.denylist_raw = list(denylist)
            self._deny_nets = _parse_networks(self.denylist_raw)

    def check_ip(self, client_ip: str | None) -> tuple[bool, str | None]:
        """Return (allowed, reason)."""
        if not self.enabled or not client_ip:
            return True, None
        try:
            addr = ipaddress.ip_address(client_ip.split("%")[0].strip())
        except ValueError:
            return True, None

        if self._allow_nets:
            if not any(addr in net for net in self._allow_nets):
                self.blocked += 1
                return False, "ip_not_in_allowlist"

        if self._deny_nets:
            if any(addr in net for net in self._deny_nets):
                self.blocked += 1
                return False, "ip_denylisted"

        return True, None

    def match_rule(self, *parts: Any) -> str | None:
        """Return the matching rule/pattern if malicious, else None."""
        if not self.enabled:
            return None

        text = " ".join(str(p) for p in parts if p is not None)
        lowered = text.lower()

        for pattern in self.patterns:
            if pattern in lowered:
                self.blocked += 1
                return f"signature:{pattern}"

        for rule in self.custom_rules:
            if not rule.lower().startswith("regex:") and rule.lower() in lowered:
                self.blocked += 1
                return f"custom:{rule}"

        for raw_rule, compiled in self._compiled_regex:
            if compiled.search(text):
                self.blocked += 1
                return raw_rule

        return None

    def is_malicious(self, *parts: Any) -> bool:
        """
        Check any number of values (query, body, headers, path, etc.).
        Returns True if a malicious pattern is found.
        """
        return self.match_rule(*parts) is not None

    def inspect_request(
        self,
        path: str,
        query: dict,
        raw_body: str = "",
        content_type: str = "",
        client_ip: str | None = None,
    ) -> tuple[bool, str | None]:
        """Full WAF inspection returning (is_blocked, reason)."""
        ip_ok, ip_reason = self.check_ip(client_ip)
        if not ip_ok:
            return True, ip_reason
        body_text = _extract_body_values(raw_body, content_type)
        rule = self.match_rule(path, query, body_text)
        if rule:
            return True, rule
        return False, None

    def status(self) -> dict:
        return {
            "enabled": self.enabled,
            "pattern_count": len(self.patterns),
            "custom_rule_count": len(self.custom_rules),
            "ip_allowlist_count": len(self._allow_nets),
            "ip_denylist_count": len(self._deny_nets),
            "blocked_total": self.blocked,
        }
