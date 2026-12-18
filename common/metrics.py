"""Prometheus metrics for every CodeGuardian service (exposed at GET /metrics).

1. HTTP metrics with the exact names and labels used by the community Grafana dashboard
   16110 "FastAPI Observability" (github.com/blueswen/fastapi-observability), so that
   dashboard works unchanged: fastapi_app_info, fastapi_requests_total,
   fastapi_responses_total, fastapi_requests_duration_seconds, fastapi_exceptions_total,
   fastapi_requests_in_progress - all labelled with app_name = the service name.
   As in that project, the path label is the route template, so raw URLs never become labels.
2. CodeGuardian business metrics (codeguardian_*): scans, gate decisions, findings per stage,
   LLM tokens, A2A calls and MCP tool calls - used by the CodeGuardian dashboard.
"""
from __future__ import annotations

import time
from typing import Any

from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest
from starlette.routing import Match

# ---------------------------------------------------------------- HTTP (dashboard 16110)
INFO = Gauge("fastapi_app_info", "FastAPI application information.", ["app_name"])
REQUESTS = Counter("fastapi_requests_total", "Total count of requests by method and path.",
                   ["method", "path", "app_name"])
RESPONSES = Counter("fastapi_responses_total", "Total count of responses by method, path and status codes.",
                    ["method", "path", "status_code", "app_name"])
REQUESTS_PROCESSING_TIME = Histogram("fastapi_requests_duration_seconds",
                                     "Histogram of requests processing time by path (in seconds)",
                                     ["method", "path", "app_name"])
EXCEPTIONS = Counter("fastapi_exceptions_total", "Total count of exceptions raised by path and exception type",
                     ["method", "path", "exception_type", "app_name"])
REQUESTS_IN_PROGRESS = Gauge("fastapi_requests_in_progress",
                             "Gauge of requests by method and path currently being processed",
                             ["method", "path", "app_name"])

# ---------------------------------------------------------------- CodeGuardian business metrics
SCANS = Counter("codeguardian_scans_total", "Finished scans by mode and final status", ["mode", "status"])
SCAN_DURATION = Histogram("codeguardian_scan_duration_seconds", "End-to-end scan duration", ["mode"],
                          buckets=(5, 10, 20, 30, 60, 90, 120, 180, 300, 600, 900))
GATE = Counter("codeguardian_gate_decisions_total", "PR gate decisions", ["decision"])
FINDINGS = Counter("codeguardian_findings_total", "Findings by pipeline stage (candidate, validated, rejected)",
                   ["stage"])
REPORT_DEFECTS = Counter("codeguardian_report_defects_total", "Defects found by the Report Validation Agent")
FILES = Counter("codeguardian_files_scanned_total", "Files in scan scope", ["mode"])
LLM_TOKENS = Counter("codeguardian_llm_tokens_total", "Azure OpenAI tokens used", ["agent"])
A2A_CALLS = Counter("codeguardian_a2a_calls_total", "Agent-to-agent calls", ["agent", "skill", "transport", "status"])
A2A_DURATION = Histogram("codeguardian_a2a_call_duration_seconds", "Agent-to-agent call duration", ["agent", "skill"],
                         buckets=(0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120, 300))
MCP_CALLS = Counter("codeguardian_mcp_tool_calls_total", "MCP tool calls", ["server", "tool", "status"])
MCP_DURATION = Histogram("codeguardian_mcp_tool_call_duration_seconds", "MCP tool call duration", ["server", "tool"],
                         buckets=(0.01, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10, 30, 60, 120))

# Initialise common label sets at 0 so increase()/rate() see the first event.
for _mode in ("full", "pr"):
    for _status in ("completed", "approved", "blocked", "failed", "overridden"):
        SCANS.labels(_mode, _status)
    SCAN_DURATION.labels(_mode)
for _d in ("APPROVE", "BLOCK"):
    GATE.labels(_d)
for _s in ("candidate", "validated", "rejected"):
    FINDINGS.labels(_s)


def record(name: str, value: float, dims: dict[str, Any]) -> None:
    """Map the telemetry.metric() events onto Prometheus metrics."""
    mode = str(dims.get("mode", "full"))
    if name == "scan_completed":
        SCANS.labels(mode, str(dims.get("status", "completed"))).inc()
    elif name == "scan_failed":
        SCANS.labels(mode, "failed").inc()
    elif name == "scan_duration_seconds":
        SCAN_DURATION.labels(mode).observe(value)
    elif name == "gate_decision":
        GATE.labels(str(dims.get("decision", "unknown"))).inc()
    elif name == "candidate_findings":
        FINDINGS.labels("candidate").inc(value)
    elif name == "validated_findings":
        FINDINGS.labels("validated").inc(value)
    elif name == "validator_rejections":
        FINDINGS.labels("rejected").inc(value)
    elif name == "report_defects":
        REPORT_DEFECTS.inc(value)
    elif name == "files_in_scope":
        FILES.labels(mode).inc(value)
    elif name == "llm_tokens":
        LLM_TOKENS.labels(str(dims.get("agent", "unknown"))).inc(value)


def metrics_payload() -> tuple[bytes, str]:
    return generate_latest(), CONTENT_TYPE_LATEST


class PrometheusMiddleware:
    """Pure ASGI middleware recording the dashboard-16110 HTTP metrics.

    `routes_owner` is the app whose routes give the path template (FastAPI or Starlette).
    Requests that match no route are passed through without metrics, as in the reference project.
    """

    def __init__(self, app: Any, app_name: str, routes_owner: Any = None) -> None:
        self.app = app
        self.app_name = app_name
        self.routes_owner = routes_owner if routes_owner is not None else app
        INFO.labels(app_name=app_name).set(1)

    def _path(self, scope: dict) -> str | None:
        return self._find(getattr(self.routes_owner, "routes", []), scope)

    def _find(self, routes: list, scope: dict) -> str | None:
        for route in routes:
            try:
                match, _ = route.matches(scope)
            except Exception:  # noqa: S112 - a route that cannot match is skipped
                continue
            if match != Match.FULL:
                continue
            path = getattr(route, "path", None)
            if path is not None:
                return path
            # included router / mount without its own path: look inside, else use the raw path
            return self._find(getattr(route, "routes", []), scope) or scope.get("path", "/")
        return None

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = self._path(scope)
        if path is None:
            await self.app(scope, receive, send)
            return
        method, name = scope["method"], self.app_name
        status = {"code": 500}

        async def send_wrapper(message: dict) -> None:
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
            await send(message)

        REQUESTS_IN_PROGRESS.labels(method=method, path=path, app_name=name).inc()
        REQUESTS.labels(method=method, path=path, app_name=name).inc()
        start = time.perf_counter()
        try:
            await self.app(scope, receive, send_wrapper)
        except Exception as exc:
            EXCEPTIONS.labels(method=method, path=path, exception_type=type(exc).__name__, app_name=name).inc()
            status["code"] = 500
            raise
        finally:
            REQUESTS_PROCESSING_TIME.labels(method=method, path=path, app_name=name).observe(time.perf_counter() - start)
            RESPONSES.labels(method=method, path=path, status_code=status["code"], app_name=name).inc()
            REQUESTS_IN_PROGRESS.labels(method=method, path=path, app_name=name).dec()


def instrument_fastapi(app: Any, app_name: str) -> None:
    """Add the middleware and a GET /metrics endpoint to a FastAPI app."""
    from fastapi.responses import Response

    app.add_middleware(PrometheusMiddleware, app_name=app_name, routes_owner=app)

    @app.get("/metrics", include_in_schema=False)
    def metrics() -> Response:
        body, ctype = metrics_payload()
        return Response(body, media_type=ctype)
