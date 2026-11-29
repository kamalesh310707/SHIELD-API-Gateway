"""
Rate limiter – in-memory fixed window & atomic Redis backend.
Supports global and per-key (IP / API key / route) limiting,
with non-blocking async methods for FastAPI handlers.
"""

import asyncio
import time
from threading import Lock
from typing import Optional

# Atomic fixed-window increment + expire in a single Redis round-trip
_LUA_INCR_EXPIRE = """
local c = redis.call('INCR', KEYS[1])
if c == 1 then
    redis.call('EXPIRE', KEYS[1], tonumber(ARGV[1]))
end
return c
"""


class RateLimiter:
    """In-memory fixed-window rate limiter (per process, per key)."""

    def __init__(self, max_tps: int = 1000):
        self.max_tps = max(1, max_tps)
        self._window = int(time.time())
        self._counts: dict[str, int] = {}
        self._lock = Lock()
        self.throttled = 0

    def set_limit(self, max_tps: int) -> None:
        with self._lock:
            self.max_tps = max(1, max_tps)

    def allow(self, key: str = "global") -> bool:
        now = int(time.time())
        with self._lock:
            if now != self._window:
                self._window = now
                self._counts.clear()
            count = self._counts.get(key, 0) + 1
            self._counts[key] = count
            if count > self.max_tps:
                self.throttled += 1
                return False
            return True

    async def allow_async(self, key: str = "global") -> bool:
        return self.allow(key)

    def status(self) -> dict:
        with self._lock:
            return {
                "backend": "memory",
                "max_tps": self.max_tps,
                "current_window_count": self._counts.get("global", sum(self._counts.values())),
                "active_keys": len(self._counts),
                "throttled_total": self.throttled,
            }


class RedisRateLimiter:
    """
    Distributed rate limiter using atomic Lua INCR + EXPIRE in Redis.
    Uses non-blocking async execution in FastAPI handlers.
    """

    def __init__(self, redis_client, max_tps: int = 1000, key_prefix: str = "shield:rl"):
        self.redis = redis_client
        self.max_tps = max(1, max_tps)
        self.key_prefix = key_prefix
        self.throttled = 0

    def set_limit(self, max_tps: int) -> None:
        self.max_tps = max(1, max_tps)

    def allow(self, key: str = "global") -> bool:
        window = int(time.time())
        redis_key = f"{self.key_prefix}:{key}:{window}"
        try:
            if hasattr(self.redis, "eval"):
                count = int(self.redis.eval(_LUA_INCR_EXPIRE, 1, redis_key, 2))
            else:
                count = int(self.redis.incr(redis_key))
                if count == 1:
                    self.redis.expire(redis_key, 2)
            if count > self.max_tps:
                self.throttled += 1
                return False
            return True
        except Exception:
            # On Redis failure, fail open to avoid total outage
            return True

    async def allow_async(self, key: str = "global") -> bool:
        return await asyncio.to_thread(self.allow, key)

    def status(self) -> dict:
        return {
            "backend": "redis",
            "max_tps": self.max_tps,
            "throttled_total": self.throttled,
        }


def create_rate_limiter(max_tps: int, redis_url: Optional[str] = None):
    """Create memory or Redis rate limiter based on config."""
    if redis_url:
        try:
            import redis
            client = redis.from_url(redis_url, decode_responses=True, socket_timeout=0.5)
            client.ping()
            return RedisRateLimiter(client, max_tps=max_tps)
        except Exception:
            pass
    return RateLimiter(max_tps=max_tps)
