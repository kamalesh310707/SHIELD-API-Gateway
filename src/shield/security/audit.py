"""
Audit logger for S.H.I.E.L.D.

Records security blocks (WAF, Auth, Rate Limit) and runtime admin actions
to a bounded in-memory ring buffer and structured logger.
"""

from collections import deque
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from threading import Lock
from typing import Any

from shield.observability.logging import get_logger

logger = get_logger("shield.audit")


@dataclass
class AuditEvent:
    timestamp: str
    category: str  # "admin" | "security"
    action: str
    outcome: str  # "allowed" | "blocked" | "changed"
    client_ip: str = ""
    correlation_id: str = ""
    detail: dict[str, Any] | None = None


class AuditLogger:
    def __init__(self, enabled: bool = True, max_events: int = 1000):
        self.enabled = enabled
        self.max_events = max(10, max_events)
        self._events: deque[AuditEvent] = deque(maxlen=self.max_events)
        self._lock = Lock()

    def record(
        self,
        *,
        category: str,
        action: str,
        outcome: str,
        client_ip: str = "",
        correlation_id: str = "",
        detail: dict[str, Any] | None = None,
    ) -> None:
        if not self.enabled:
            return
        event = AuditEvent(
            timestamp=datetime.now(UTC).isoformat(),
            category=category,
            action=action,
            outcome=outcome,
            client_ip=client_ip,
            correlation_id=correlation_id,
            detail=detail or {},
        )
        with self._lock:
            self._events.append(event)
        logger.info(
            f"AUDIT category={category} action={action} outcome={outcome} "
            f"ip={client_ip} cid={correlation_id} detail={detail or {}}"
        )

    def recent(self, limit: int = 100, category: str | None = None) -> list[dict]:
        with self._lock:
            items = list(self._events)
        if category:
            items = [e for e in items if e.category == category]
        return [asdict(e) for e in reversed(items[-limit:])]

    def clear(self) -> None:
        with self._lock:
            self._events.clear()
