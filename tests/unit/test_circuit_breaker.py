"""Unit tests for the circuit breaker."""

import time

from shield.resilience.circuit_breaker import CircuitBreaker, State


def test_starts_closed():
    cb = CircuitBreaker("test", failure_threshold=3, recovery_timeout=1.0)
    assert cb.state == State.CLOSED
    assert cb.allow() is True


def test_opens_after_threshold():
    cb = CircuitBreaker("test", failure_threshold=3, recovery_timeout=10.0)
    for _ in range(3):
        cb.record_failure()
    assert cb.state == State.OPEN
    assert cb.allow() is False


def test_half_open_after_timeout():
    cb = CircuitBreaker("test", failure_threshold=2, recovery_timeout=0.05)
    cb.record_failure()
    cb.record_failure()
    assert cb.state == State.OPEN
    time.sleep(0.06)
    assert cb.allow() is True
    assert cb.state == State.HALF_OPEN


def test_success_closes_from_half_open():
    cb = CircuitBreaker("test", failure_threshold=2, recovery_timeout=0.01)
    cb.record_failure()
    cb.record_failure()
    time.sleep(0.02)
    cb.allow()  # → HALF_OPEN
    cb.record_success()
    assert cb.state == State.CLOSED


def test_failure_in_half_open_reopens():
    cb = CircuitBreaker("test", failure_threshold=2, recovery_timeout=0.01)
    cb.record_failure()
    cb.record_failure()
    time.sleep(0.02)
    cb.allow()
    assert cb.state == State.HALF_OPEN
    cb.record_failure()
    assert cb.state == State.OPEN


def test_reset():
    cb = CircuitBreaker("test", failure_threshold=1)
    cb.record_failure()
    assert cb.state == State.OPEN
    cb.reset()
    assert cb.state == State.CLOSED
    assert cb.failure_count == 0
