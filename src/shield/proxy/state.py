"""
Runtime state for the proxy layer (connections, basic stats).
"""

from dataclasses import dataclass, field


@dataclass
class ProxyState:
    connections: dict[str, int] = field(default_factory=dict)
    handled: dict[str, int] = field(default_factory=dict)
    total_requests: int = 0
    success: int = 0
    failures: int = 0

    def ensure_service(self, name: str) -> None:
        if name not in self.connections:
            self.connections[name] = 0
        if name not in self.handled:
            self.handled[name] = 0

    def reset(self) -> None:
        self.total_requests = 0
        self.success = 0
        self.failures = 0
        for k in self.handled:
            self.handled[k] = 0


# Module-level singleton for Phase 1 (will evolve later)
proxy_state = ProxyState()
