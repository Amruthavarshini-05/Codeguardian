"""Minimal, spec-shaped Agent2Agent (A2A) implementation.

Each agent service publishes an *agent card* at /.well-known/agent-card.json (and the
legacy /.well-known/agent.json) and accepts JSON-RPC 2.0 `message/send` and `tasks/get`
requests. Payloads travel as a `data` part; results come back as task artifacts.
This mirrors the A2A specification's JSON-RPC binding, so the services interoperate with
the official a2a-sdk client and with Foundry's A2A tool. It is implemented directly here
(about 200 lines) to keep the wire format visible for learning and to avoid SDK churn.

`call_agent(name, skill, payload)` is what the Orchestrator uses: over HTTP when
<NAME>_A2A_URL is configured, otherwise in-process with the same JSON round trip.
"""
from __future__ import annotations

import importlib
import json
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .config import get_settings
from .logging import correlation_id, get_logger, log_event
from .models import utcnow
from .security import issue_token, verify_token
from .telemetry import span

log = get_logger("a2a")
PROTOCOL_VERSION = "0.3.0"


class A2AError(RuntimeError):
    pass


@dataclass
class Skill:
    id: str
    name: str
    description: str
    handler: Callable[[dict], dict]
    tags: list[str] = field(default_factory=list)


@dataclass
class AgentSpec:
    name: str
    description: str
    skills: list[Skill]
    version: str = "1.0.0"

    def card(self, url: str) -> dict:
        return {
            "protocolVersion": PROTOCOL_VERSION,
            "name": self.name,
            "description": self.description,
            "url": url,
            "preferredTransport": "JSONRPC",
            "version": self.version,
            "capabilities": {"streaming": False, "pushNotifications": False},
            "defaultInputModes": ["application/json"],
            "defaultOutputModes": ["application/json"],
            "securitySchemes": {"bearer": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}},
            "security": [{"bearer": []}],
            "skills": [
                {"id": s.id, "name": s.name, "description": s.description, "tags": s.tags,
                 "inputModes": ["application/json"], "outputModes": ["application/json"]}
                for s in self.skills
            ],
        }

    def run_skill(self, skill_id: str, payload: dict) -> dict:
        for s in self.skills:
            if s.id == skill_id:
                return s.handler(payload)
        raise A2AError(f"{self.name} does not advertise skill '{skill_id}'")


def _task(result: dict | None, state: str, context_id: str, error: str = "") -> dict:
    task: dict[str, Any] = {
        "kind": "task",
        "id": str(uuid.uuid4()),
        "contextId": context_id,
        "status": {"state": state, "timestamp": utcnow()},
        "artifacts": [],
    }
    if result is not None:
        task["artifacts"].append({"artifactId": str(uuid.uuid4()), "name": "result",
                                  "parts": [{"kind": "data", "data": result}]})
    if error:
        task["status"]["message"] = {"role": "agent", "kind": "message", "messageId": str(uuid.uuid4()),
                                     "parts": [{"kind": "text", "text": error}]}
    return task


def build_a2a_app(spec: AgentSpec, port: int = 8000):
    """FastAPI app exposing the agent card and JSON-RPC endpoint."""
    from .metrics import instrument_fastapi
    from .telemetry import setup_telemetry

    setup_telemetry(spec.name)
    app = FastAPI(title=spec.name, description=spec.description)
    instrument_fastapi(app, spec.name)
    tasks: dict[str, dict] = {}

    def base_url(req: Request) -> str:
        return str(req.base_url).rstrip("/")

    @app.get("/health")
    def health() -> dict:
        return {"status": "ok", "agent": spec.name}

    @app.get("/.well-known/agent-card.json")
    @app.get("/.well-known/agent.json")
    def card(req: Request) -> dict:
        return spec.card(base_url(req) + "/")

    @app.post("/")
    def jsonrpc(req_body: dict, request: Request) -> JSONResponse:
        rpc_id = req_body.get("id")
        token = request.headers.get("authorization", "").removeprefix("Bearer ").strip() or None
        if not verify_token(token, spec.name):
            return JSONResponse({"jsonrpc": "2.0", "id": rpc_id,
                                 "error": {"code": -32001, "message": "unauthorised"}}, status_code=401)
        method = req_body.get("method")
        params = req_body.get("params", {})
        if method == "tasks/get":
            t = tasks.get(params.get("id", ""))
            if not t:
                return JSONResponse({"jsonrpc": "2.0", "id": rpc_id,
                                     "error": {"code": -32001, "message": "task not found"}})
            return JSONResponse({"jsonrpc": "2.0", "id": rpc_id, "result": t})
        if method != "message/send":
            return JSONResponse({"jsonrpc": "2.0", "id": rpc_id,
                                 "error": {"code": -32601, "message": f"method {method} not found"}})
        message = params.get("message", {})
        data = next((p.get("data") for p in message.get("parts", []) if p.get("kind") == "data"), None)
        if not isinstance(data, dict) or "skill" not in data:
            return JSONResponse({"jsonrpc": "2.0", "id": rpc_id,
                                 "error": {"code": -32602, "message": "expected data part with 'skill'"}})
        ctx = message.get("contextId") or str(uuid.uuid4())
        correlation_id.set((params.get("metadata") or {}).get("correlation_id", ctx))
        try:
            with span(f"a2a.{spec.name}.{data['skill']}"):
                result = spec.run_skill(data["skill"], data.get("input", {}))
            task = _task(result, "completed", ctx)
        except Exception as exc:  # surfaced to caller as a failed task
            log.exception("skill failed")
            task = _task(None, "failed", ctx, error=str(exc))
        tasks[task["id"]] = task
        if len(tasks) > 500:
            tasks.pop(next(iter(tasks)))
        return JSONResponse({"jsonrpc": "2.0", "id": rpc_id, "result": task})

    return app


class A2AClient:
    def __init__(self, agent: str, url: str, timeout: float | None = None) -> None:
        self.agent = agent
        self.url = url.rstrip("/")
        self.timeout = timeout or get_settings().a2a_timeout
        self._card: dict | None = None

    def _headers(self) -> dict:
        h = {"Content-Type": "application/json", "X-Correlation-Id": correlation_id.get()}
        token = issue_token(self.agent)
        if token:
            h["Authorization"] = f"Bearer {token}"
        return h

    def card(self) -> dict:
        if self._card is None:
            r = httpx.get(f"{self.url}/.well-known/agent-card.json", timeout=15)
            r.raise_for_status()
            self._card = r.json()
        return self._card

    def send(self, skill: str, payload: dict, retries: int = 1) -> dict:
        card = self.card()
        if skill not in {s["id"] for s in card.get("skills", [])}:
            raise A2AError(f"agent {self.agent} does not advertise skill {skill}")
        body = {
            "jsonrpc": "2.0", "id": str(uuid.uuid4()), "method": "message/send",
            "params": {
                "message": {"role": "user", "kind": "message", "messageId": str(uuid.uuid4()),
                            "contextId": correlation_id.get(),
                            "parts": [{"kind": "data", "data": {"skill": skill, "input": payload}}]},
                "metadata": {"correlation_id": correlation_id.get()},
            },
        }
        last: Exception | None = None
        for attempt in range(retries + 1):
            try:
                r = httpx.post(card.get("url", self.url + "/"), json=body, headers=self._headers(),
                               timeout=self.timeout)
                data = r.json()
                if "error" in data:
                    raise A2AError(f"{self.agent}: {data['error'].get('message')}")
                task = data["result"]
                if task["status"]["state"] != "completed":
                    msg = task["status"].get("message", {}).get("parts", [{}])[0].get("text", "")
                    raise A2AError(f"{self.agent} task {task['status']['state']}: {msg}")
                return task["artifacts"][0]["parts"][0]["data"]
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last = exc
                log_event(log, "a2a transport error, retrying", agent=self.agent, attempt=attempt)
                time.sleep(1.5 * (attempt + 1))
        raise A2AError(f"{self.agent} unreachable after {retries + 1} attempts: {last}")


_AGENTS = {
    "scanner-agent": ("scanner_a2a_url", "services.scanner_agent.agent"),
    "validator-agent": ("validator_a2a_url", "services.validator_agent.agent"),
    "report-agent": ("report_a2a_url", "services.report_agent.agent"),
    "report-validator-agent": ("report_validator_a2a_url", "services.report_validator_agent.agent"),
    "pr-gate-agent": ("prgate_a2a_url", "services.pr_gate_agent.agent"),
}
_clients: dict[str, A2AClient] = {}


def call_agent(agent: str, skill: str, payload: dict) -> dict:
    from .metrics import A2A_CALLS, A2A_DURATION

    attr, module = _AGENTS[agent]
    url = getattr(get_settings(), attr)
    transport = "http" if url else "inprocess"
    start, status = time.perf_counter(), "error"
    try:
        with span("a2a.call", agent=agent, skill=skill, transport=transport):
            if url:
                client = _clients.setdefault(agent, A2AClient(agent, url))
                result = client.send(skill, payload)
            else:
                spec: AgentSpec = importlib.import_module(module).SPEC
                # identical JSON round trip as over the wire, so behaviour never diverges
                result = json.loads(json.dumps(spec.run_skill(skill, json.loads(json.dumps(payload, default=str))),
                                               default=str))
        status = "ok"
        return result
    finally:
        A2A_CALLS.labels(agent, skill, transport, status).inc()
        A2A_DURATION.labels(agent, skill).observe(time.perf_counter() - start)
