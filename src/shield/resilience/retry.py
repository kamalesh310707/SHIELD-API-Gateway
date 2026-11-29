"""
Retry helper with exponential backoff + jitter.
"""

import asyncio
import random
from collections.abc import Awaitable, Callable
from typing import TypeVar

T = TypeVar("T")


async def retry_async(
    func: Callable[[], Awaitable[T]],
    *,
    max_attempts: int = 3,
    base_delay: float = 0.1,
    max_delay: float = 2.0,
    retry_on: tuple = (Exception,),
) -> T:
    """
    Execute `func` with retries.
    Uses exponential backoff with full jitter.
    """
    last_exc: Exception | None = None

    for attempt in range(1, max_attempts + 1):
        try:
            return await func()
        except retry_on as exc:
            last_exc = exc
            if attempt == max_attempts:
                break
            # Full jitter: random between 0 and min(max_delay, base * 2^attempt)
            delay = min(max_delay, base_delay * (2 ** (attempt - 1)))
            delay = random.uniform(0, delay)
            await asyncio.sleep(delay)

    raise last_exc  # type: ignore[misc]
