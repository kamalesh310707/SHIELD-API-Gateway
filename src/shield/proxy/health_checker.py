"""
Active background health checker for upstream services.
Probes upstreams periodically so dead instances are removed from rotation
before client traffic hits them.
"""

import asyncio
from typing import Callable

import httpx

from shield.observability.logging import get_logger

logger = get_logger("shield.health_checker")


class ActiveHealthChecker:
    def __init__(
        self,
        services_fn: Callable[[], dict[str, str]],
        path: str = "/health",
        interval: float = 10.0,
        timeout: float = 2.0,
    ):
        self._services_fn = services_fn
        self.path = "/" + path.lstrip("/")
        self.interval = max(1.0, interval)
        self.timeout = max(0.2, timeout)
        self._healthy: dict[str, bool] = {}
        self._task: asyncio.Task | None = None

    def is_healthy(self, name: str) -> bool:
        # Unknown upstreams default to healthy until first failed probe
        return self._healthy.get(name, True)

    def status(self) -> dict[str, bool]:
        return dict(self._healthy)

    async def probe_once(self, client: httpx.AsyncClient | None = None) -> dict[str, bool]:
        services = self._services_fn()
        if not services:
            return {}
        own = client is None
        if own:
            client = httpx.AsyncClient(timeout=self.timeout)
        try:
            for name, base_url in services.items():
                url = base_url.rstrip("/") + self.path
                try:
                    resp = await client.get(url)
                    healthy = resp.status_code < 500
                except Exception:
                    healthy = False
                prev = self._healthy.get(name, True)
                if prev != healthy:
                    logger.warning(f"Upstream {name} health changed: {prev} -> {healthy}")
                self._healthy[name] = healthy
        finally:
            if own:
                await client.aclose()
        return self.status()

    async def _loop(self) -> None:
        while True:
            await self.probe_once()
            await asyncio.sleep(self.interval)

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._loop())

    async def stop(self) -> None:
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
