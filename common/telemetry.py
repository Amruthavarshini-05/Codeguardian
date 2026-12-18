"""Observability (Phase 13). Uses Azure Monitor OpenTelemetry when
APPLICATIONINSIGHTS_CONNECTION_STRING is set; otherwise spans become JSON log lines.
Every metric needed for the workbook is emitted as a 'metric' log event as well, so the
KQL queries in infra/monitoring work against either source."""
from __future__ import annotations

import os
import time
from collections.abc import Iterator
from contextlib import contextmanager

from .logging import correlation_id, get_logger, log_event

log = get_logger("telemetry")
_tracer = None


def setup_telemetry(service_name: str) -> None:
    global _tracer
    os.environ.setdefault("OTEL_SERVICE_NAME", service_name)
    if os.environ.get("APPLICATIONINSIGHTS_CONNECTION_STRING"):
        try:
            from azure.monitor.opentelemetry import configure_azure_monitor
            from opentelemetry import trace

            configure_azure_monitor()
            _tracer = trace.get_tracer(service_name)
            log_event(log, "azure monitor telemetry enabled", service=service_name)
        except Exception as exc:  # pragma: no cover - optional dependency
            log_event(log, "telemetry disabled", error=str(exc))


@contextmanager
def span(name: str, **attrs: object) -> Iterator[dict]:
    """Trace a unit of work. Yields a dict where callers can add attributes."""
    extra: dict = {}
    start = time.perf_counter()
    if _tracer is not None:
        with _tracer.start_as_current_span(name) as s:
            s.set_attribute("scan_id", correlation_id.get())
            for k, v in attrs.items():
                s.set_attribute(k, str(v))
            yield extra
            for k, v in extra.items():
                s.set_attribute(k, str(v))
    else:
        yield extra
    log_event(log, "span", span=name, duration_ms=round((time.perf_counter() - start) * 1000, 1),
              **{k: str(v) for k, v in {**attrs, **extra}.items()})


def metric(name: str, value: float, **dims: object) -> None:
    log_event(log, "metric", metric=name, value=value, **{k: str(v) for k, v in dims.items()})
    try:  # same event as a Prometheus metric (scraped from /metrics)
        from .metrics import record

        record(name, float(value), dims)
    except Exception:  # noqa: S110 - metrics must never break a scan
        pass
