"""Tracing and lightweight metrics.

If OTEL_ENDPOINT is set and opentelemetry is installed, spans go to an OTLP
collector (Jaeger, Grafana Tempo, Azure Monitor via the collector). Otherwise
``span()`` is a near-free no-op that still records durations in-process so the
eval harness and /metrics endpoint can report latency percentiles.

Every agent node is wrapped with ``@traced("k1.synthesize")`` - one trace per
request shows the whole multi-agent fan-out, which is how you debug "why was
this answer slow / wrong" in production.
"""
from __future__ import annotations

import functools
import logging
import time
from collections import defaultdict
from contextlib import contextmanager
from typing import Any, Callable

import numpy as np

from .config import get_settings

log = logging.getLogger("telemetry")
_tracer = None
LATENCIES: dict[str, list[float]] = defaultdict(list)
COUNTERS: dict[str, int] = defaultdict(int)


def setup_tracing() -> None:
    global _tracer
    s = get_settings()
    if not s.otel_endpoint:
        return
    try:
        from opentelemetry import trace
        from opentelemetry.exporter.otlp.proto.grpc.trace_exporter import OTLPSpanExporter
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor

        provider = TracerProvider(resource=Resource.create({"service.name": s.service_name}))
        provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=s.otel_endpoint, insecure=True)))
        trace.set_tracer_provider(provider)
        _tracer = trace.get_tracer(s.service_name)
        log.info("OpenTelemetry tracing -> %s", s.otel_endpoint)
    except ImportError:
        log.warning("OTEL_ENDPOINT set but opentelemetry packages not installed")


@contextmanager
def span(name: str, **attrs: Any):
    t0 = time.perf_counter()
    if _tracer is not None:
        with _tracer.start_as_current_span(name) as sp:
            for k, v in attrs.items():
                sp.set_attribute(k, v if isinstance(v, (str, int, float, bool)) else str(v))
            yield sp
    else:
        yield None
    LATENCIES[name].append((time.perf_counter() - t0) * 1000)
    if len(LATENCIES[name]) > 5000:
        del LATENCIES[name][:2500]


def traced(name: str) -> Callable:
    def deco(fn: Callable) -> Callable:
        @functools.wraps(fn)
        def wrapper(*a, **kw):
            with span(name):
                return fn(*a, **kw)

        return wrapper

    return deco


def incr(name: str, n: int = 1) -> None:
    COUNTERS[name] += n


def latency_summary() -> dict[str, dict[str, float]]:
    out = {}
    for name, xs in LATENCIES.items():
        if xs:
            a = np.asarray(xs)
            out[name] = {"count": len(xs), "p50_ms": float(np.percentile(a, 50)),
                         "p95_ms": float(np.percentile(a, 95)), "max_ms": float(a.max())}
    return out
