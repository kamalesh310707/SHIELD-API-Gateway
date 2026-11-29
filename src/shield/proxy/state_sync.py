"""
Shared Redis control-plane configuration sync for multi-instance S.H.I.E.L.D.

When SHIELD_REDIS_URL is configured, runtime admin mutations (LB algorithm,
max TPS, WAF enabled) are persisted to Redis so all replicas converge.
"""

import asyncio
import json
from typing import Any


class ControlPlaneSync:
    def __init__(self, redis_client=None, key: str = "shield:control_plane:config"):
        self.redis = redis_client
        self.key = key

    def publish(self, updates: dict[str, Any]) -> None:
        if self.redis is None:
            return
        try:
            for k, v in updates.items():
                self.redis.hset(self.key, k, json.dumps(v))
        except Exception:
            pass

    async def publish_async(self, updates: dict[str, Any]) -> None:
        if self.redis is None:
            return
        await asyncio.to_thread(self.publish, updates)

    def fetch(self) -> dict[str, Any]:
        if self.redis is None:
            return {}
        try:
            raw = self.redis.hgetall(self.key) or {}
            out: dict[str, Any] = {}
            for k, v in raw.items():
                try:
                    out[k] = json.loads(v)
                except Exception:
                    out[k] = v
            return out
        except Exception:
            return {}

    async def fetch_async(self) -> dict[str, Any]:
        if self.redis is None:
            return {}
        return await asyncio.to_thread(self.fetch)


def create_control_plane_sync(redis_url: str | None = None) -> ControlPlaneSync:
    if redis_url:
        try:
            import redis
            client = redis.from_url(redis_url, decode_responses=True, socket_timeout=0.5)
            client.ping()
            return ControlPlaneSync(redis_client=client)
        except Exception:
            pass
    return ControlPlaneSync(redis_client=None)
