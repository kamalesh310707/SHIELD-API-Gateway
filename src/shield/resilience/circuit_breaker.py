"""
Circuit Breaker for S.H.I.E.L.D.

States: CLOSED -> OPEN -> HALF_OPEN -> CLOSED
Supports both in-memory (single instance) and Redis-backed (multi-instance)
shared state with fail-open fallback.
"""

import asyncio
import time
from enum import Enum


class State(str, Enum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class CircuitBreaker:
    def __init__(
        self,
        name: str,
        failure_threshold: int = 3,
        recovery_timeout: float = 10.0,
        half_open_success_threshold: int = 1,
    ):
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.half_open_success_threshold = half_open_success_threshold

        self.state = State.CLOSED
        self.failure_count = 0
        self.success_count = 0
        self.last_failure_time = 0.0

    def allow(self) -> bool:
        """Return True if a request is allowed to proceed."""
        if self.state == State.CLOSED:
            return True

        if self.state == State.OPEN:
            if time.time() - self.last_failure_time >= self.recovery_timeout:
                self.state = State.HALF_OPEN
                self.success_count = 0
                return True
            return False

        # HALF_OPEN - allow limited traffic
        return True

    async def allow_async(self) -> bool:
        return self.allow()

    async def record_success_async(self) -> None:
        self.record_success()

    async def record_failure_async(self) -> None:
        self.record_failure()

    def record_success(self) -> None:
        if self.state == State.HALF_OPEN:
            self.success_count += 1
            if self.success_count >= self.half_open_success_threshold:
                self.state = State.CLOSED
                self.failure_count = 0
                self.success_count = 0
        else:
            self.failure_count = 0

    def record_failure(self) -> None:
        self.failure_count += 1
        self.last_failure_time = time.time()

        if self.state == State.HALF_OPEN:
            self.state = State.OPEN
            self.success_count = 0
        elif self.failure_count >= self.failure_threshold:
            self.state = State.OPEN

    def reset(self) -> None:
        self.state = State.CLOSED
        self.failure_count = 0
        self.success_count = 0
        self.last_failure_time = 0.0

    def status(self) -> dict:
        return {
            "name": self.name,
            "state": self.state.value,
            "failure_count": self.failure_count,
            "success_count": self.success_count,
            "backend": "memory",
        }


class RedisCircuitBreaker:
    """
    Distributed Circuit Breaker backed by Redis Hash.
    Falls back to allowing traffic on transient Redis errors.
    """

    def __init__(
        self,
        redis_client,
        name: str,
        failure_threshold: int = 3,
        recovery_timeout: float = 10.0,
        half_open_success_threshold: int = 1,
        key_prefix: str = "shield:cb",
    ):
        self.redis = redis_client
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.half_open_success_threshold = half_open_success_threshold
        self.key = f"{key_prefix}:{name}"

    def _read_state(self) -> tuple[State, int, int, float]:
        data = self.redis.hgetall(self.key) or {}
        raw_state = data.get("state", State.CLOSED.value)
        try:
            state = State(raw_state)
        except ValueError:
            state = State.CLOSED
        failures = int(data.get("failure_count", 0))
        successes = int(data.get("success_count", 0))
        last_failure = float(data.get("last_failure_time", 0.0))
        return state, failures, successes, last_failure

    @property
    def state(self) -> State:
        try:
            st, _, _, _ = self._read_state()
            return st
        except Exception:
            return State.CLOSED

    def allow(self) -> bool:
        try:
            state, _, _, last_failure = self._read_state()
            if state == State.CLOSED:
                return True
            if state == State.OPEN:
                if time.time() - last_failure >= self.recovery_timeout:
                    self.redis.hset(
                        self.key,
                        mapping={"state": State.HALF_OPEN.value, "success_count": "0"},
                    )
                    return True
                return False
            return True
        except Exception:
            return True

    def record_success(self) -> None:
        try:
            state, _, successes, _ = self._read_state()
            if state == State.HALF_OPEN:
                successes += 1
                if successes >= self.half_open_success_threshold:
                    self.redis.hset(
                        self.key,
                        mapping={
                            "state": State.CLOSED.value,
                            "failure_count": "0",
                            "success_count": "0",
                        },
                    )
                else:
                    self.redis.hset(self.key, "success_count", str(successes))
            else:
                self.redis.hset(self.key, "failure_count", "0")
        except Exception:
            pass

    def record_failure(self) -> None:
        try:
            state, failures, _, _ = self._read_state()
            failures += 1
            now = str(time.time())
            if state == State.HALF_OPEN or failures >= self.failure_threshold:
                self.redis.hset(
                    self.key,
                    mapping={
                        "state": State.OPEN.value,
                        "failure_count": str(failures),
                        "success_count": "0",
                        "last_failure_time": now,
                    },
                )
            else:
                self.redis.hset(
                    self.key,
                    mapping={
                        "state": state.value,
                        "failure_count": str(failures),
                        "last_failure_time": now,
                    },
                )
        except Exception:
            pass

    def reset(self) -> None:
        try:
            self.redis.hset(
                self.key,
                mapping={
                    "state": State.CLOSED.value,
                    "failure_count": "0",
                    "success_count": "0",
                    "last_failure_time": "0.0",
                },
            )
        except Exception:
            pass

    async def allow_async(self) -> bool:
        return await asyncio.to_thread(self.allow)

    async def record_success_async(self) -> None:
        await asyncio.to_thread(self.record_success)

    async def record_failure_async(self) -> None:
        await asyncio.to_thread(self.record_failure)

    def status(self) -> dict:
        try:
            state, failures, successes, _ = self._read_state()
            return {
                "name": self.name,
                "state": state.value,
                "failure_count": failures,
                "success_count": successes,
                "backend": "redis",
            }
        except Exception:
            return {
                "name": self.name,
                "state": State.CLOSED.value,
                "failure_count": 0,
                "success_count": 0,
                "backend": "redis-fallback",
            }


class CircuitBreakerRegistry:
    """Manages one circuit breaker per upstream service."""

    def __init__(
        self,
        failure_threshold: int = 3,
        recovery_timeout: float = 10.0,
        redis_client=None,
    ):
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self.redis_client = redis_client
        self._breakers: dict[str, CircuitBreaker | RedisCircuitBreaker] = {}

    def get(self, name: str) -> CircuitBreaker | RedisCircuitBreaker:
        if name not in self._breakers:
            if self.redis_client is not None:
                self._breakers[name] = RedisCircuitBreaker(
                    redis_client=self.redis_client,
                    name=name,
                    failure_threshold=self.failure_threshold,
                    recovery_timeout=self.recovery_timeout,
                )
            else:
                self._breakers[name] = CircuitBreaker(
                    name=name,
                    failure_threshold=self.failure_threshold,
                    recovery_timeout=self.recovery_timeout,
                )
        return self._breakers[name]

    def all_status(self) -> list[dict]:
        return [b.status() for b in self._breakers.values()]

    def reset_all(self) -> None:
        for b in self._breakers.values():
            b.reset()


def create_cb_registry(
    failure_threshold: int = 3,
    recovery_timeout: float = 10.0,
    redis_url: str | None = None,
) -> CircuitBreakerRegistry:
    """Create a CircuitBreakerRegistry, optionally backed by Redis."""
    if redis_url:
        try:
            import redis
            client = redis.from_url(redis_url, decode_responses=True)
            client.ping()
            return CircuitBreakerRegistry(
                failure_threshold=failure_threshold,
                recovery_timeout=recovery_timeout,
                redis_client=client,
            )
        except Exception:
            pass
    return CircuitBreakerRegistry(
        failure_threshold=failure_threshold,
        recovery_timeout=recovery_timeout,
    )
