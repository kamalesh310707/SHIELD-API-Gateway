"""
Distributed tracing for S.H.I.E.L.D.

Implements W3C Trace Context (`traceparent`) propagation and span recording.
Uses OpenTelemetry SDK when installed, with a lightweight built-in W3C
fallback so trace headers and span timings always work.
"""

import secrets
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass


@dataclass
class SpanContext:
    trace_id: str
    span_id: str
    parent_span_id: str | None = None
    traceparent: str = ""
    start_time: float = 0.0
    end_time: float = 0.0
    name: str = ""
    attributes: dict | None = None

    @property
    def duration_ms(self) -> float:
        if self.end_time and self.start_time:
            return round((self.end_time - self.start_time) * 1000, 3)
        return 0.0


def parse_traceparent(header: str | None) -> tuple[str | None, str | None]:
    """Parse W3C traceparent `00-<trace_id>-<span_id>-<flags>`."""
    if not header:
        return None, None
    parts = header.strip().split("-")
    if len(parts) != 4:
        return None, None
    _, trace_id, span_id, _ = parts
    if len(trace_id) == 32 and len(span_id) == 16:
        return trace_id, span_id
    return None, None


def _new_trace_id() -> str:
    return secrets.token_hex(16)


def _new_span_id() -> str:
    return secrets.token_hex(8)


def build_traceparent(trace_id: str, span_id: str, sampled: bool = True) -> str:
    flags = "01" if sampled else "00"
    return f"00-{trace_id}-{span_id}-{flags}"


class Tracer:
    def __init__(self, service_name: str = "shield-gateway", enabled: bool = True):
        self.service_name = service_name
        self.enabled = enabled
        self._otel_tracer = None
        if enabled:
            try:
                from opentelemetry import trace  # type: ignore
                self._otel_tracer = trace.get_tracer(service_name)
            except ImportError:
                self._otel_tracer = None

    @contextmanager
    def start_span(
        self,
        name: str,
        incoming_traceparent: str | None = None,
        attributes: dict | None = None,
    ) -> Iterator[SpanContext]:
        trace_id, parent_span_id = parse_traceparent(incoming_traceparent)
        if not trace_id:
            trace_id = _new_trace_id()
        span_id = _new_span_id()
        ctx = SpanContext(
            trace_id=trace_id,
            span_id=span_id,
            parent_span_id=parent_span_id,
            traceparent=build_traceparent(trace_id, span_id),
            start_time=time.perf_counter(),
            name=name,
            attributes=attributes or {},
        )
        if self._otel_tracer is not None:
            with self._otel_tracer.start_as_current_span(name):
                try:
                    yield ctx
                finally:
                    ctx.end_time = time.perf_counter()
        else:
            try:
                yield ctx
            finally:
                ctx.end_time = time.perf_counter()
