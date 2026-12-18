"""Orchestrator Agent API (external ingress).

POST /scans                    start a full (or PR-mode) scan             [X-API-Key]
GET  /scans/{id}               status, counts, decision, report links     [X-API-Key]
POST /scans/{id}/override      human override of a blocked PR (resumes the paused graph) [X-API-Key]
POST /feedback                 mark a finding false_positive / accepted_risk / fixed     [X-API-Key]
GET  /reports/{id}/report.EXT  html | pdf | json                          [signed link]
POST /webhooks/github          GitHub PR events                           [HMAC signature]
GET  /health
"""
from __future__ import annotations

import hmac

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import Response

from common.config import get_settings
from common.memory import get_memory
from common.metrics import instrument_fastapi
from common.models import Feedback, Override, ScanRequest
from common.storage import CONTENT_TYPES, get_storage
from common.telemetry import setup_telemetry

from .jobs import submit_override, submit_scan
from .links import verify
from .webhook import router as webhook_router

setup_telemetry("orchestrator")
app = FastAPI(title="CodeGuardian AI - Orchestrator", version="1.0.0")
instrument_fastapi(app, "orchestrator")
app.include_router(webhook_router)


def _auto_ingest() -> None:
    """Load the knowledge base into Azure AI Search on first start (AUTO_INGEST=true), so no
    local tooling is needed after deployment. Skipped when the index already has documents."""
    import os
    import threading

    s = get_settings()
    if not s.search_endpoint or os.environ.get("AUTO_INGEST", "false").lower() != "true":
        return

    def run() -> None:
        from common.logging import get_logger, log_event

        log = get_logger("ingest")
        try:
            from azure.search.documents import SearchClient

            from common.azure_auth import search_credential

            try:
                count = SearchClient(s.search_endpoint, s.search_index, search_credential()).get_document_count()
            except Exception:
                count = 0  # index does not exist yet
            if count:
                log_event(log, "knowledge index present", documents=count)
                return
            from rag.ingest import build_chunks, push_azure

            push_azure(build_chunks())
            log_event(log, "knowledge index created", index=s.search_index)
        except Exception as exc:  # the API keeps working with local retrieval fallback
            log_event(log, "auto ingest failed", error=str(exc))

    threading.Thread(target=run, daemon=True).start()


_auto_ingest()


def require_api_key(x_api_key: str = Header(default="")) -> None:
    key = get_settings().api_key
    if key and not hmac.compare_digest(x_api_key, key):
        raise HTTPException(status_code=401, detail="invalid API key")


@app.get("/health")
def health() -> dict:
    return {"status": "ok", "service": "orchestrator"}


class ScanBody(ScanRequest):
    changed_files: list[str] | None = None  # PR mode without GitHub (local testing)


@app.post("/scans", status_code=202, dependencies=[Depends(require_api_key)])
def start_scan(body: ScanBody) -> dict:
    scan_id = submit_scan(body.model_dump())
    return {"scan_id": scan_id, "status_url": f"/scans/{scan_id}"}


@app.get("/scans/{scan_id}", dependencies=[Depends(require_api_key)])
def get_scan(scan_id: str) -> dict:
    run = get_memory().get_run(scan_id)
    if not run:
        raise HTTPException(404, "unknown scan")
    return run


@app.post("/scans/{scan_id}/override", dependencies=[Depends(require_api_key)])
def override(scan_id: str, body: Override) -> dict:
    allowed = {u.strip() for u in get_settings().override_users.split(",") if u.strip()}
    if allowed and body.reviewer not in allowed:
        raise HTTPException(403, "reviewer is not authorised to override the gate")
    run = get_memory().get_run(scan_id)
    if not run or run.get("status") != "blocked":
        raise HTTPException(409, "only a blocked PR scan can be overridden")
    submit_override(scan_id, body.reviewer, body.reason, body.approve)
    return {"status": "accepted", "scan_id": scan_id}


@app.post("/feedback", dependencies=[Depends(require_api_key)])
def feedback(body: Feedback) -> dict:
    get_memory().add_feedback(body)
    return {"status": "recorded", "fingerprint": body.fingerprint, "decision": body.decision}


@app.get("/reports/{scan_id}/report.{ext}")
def get_report(scan_id: str, ext: str, sig: str = "") -> Response:
    if ext not in CONTENT_TYPES:
        raise HTTPException(404)
    if not verify(scan_id, sig):
        raise HTTPException(403, "invalid or missing signature")
    data = get_storage().load(f"{scan_id}/report.{ext}")
    if data is None:
        raise HTTPException(404, "report not found")
    return Response(data, media_type=CONTENT_TYPES[ext])


# --------------------------------------------------------------------------- dashboard API + UI
from pathlib import Path  # noqa: E402

import httpx  # noqa: E402
from fastapi.responses import FileResponse  # noqa: E402

UI_FILE = Path(__file__).parent / "static" / "index.html"
SERVICES = [  # (display name, kind, settings attribute)
    ("scanner-agent", "A2A agent", "scanner_a2a_url"), ("validator-agent", "A2A agent", "validator_a2a_url"),
    ("report-agent", "A2A agent", "report_a2a_url"), ("report-validator-agent", "A2A agent", "report_validator_a2a_url"),
    ("pr-gate-agent", "A2A agent", "prgate_a2a_url"), ("repo-mcp", "MCP server", "repo_mcp_url"),
    ("analysis-mcp", "MCP server", "analysis_mcp_url"), ("github-mcp", "MCP server", "github_mcp_url"),
]


@app.get("/", include_in_schema=False)
@app.get("/ui", include_in_schema=False)
def ui() -> FileResponse:
    return FileResponse(UI_FILE, media_type="text/html")


@app.get("/api/config", dependencies=[Depends(require_api_key)])
def api_config() -> dict:
    from common.azure_auth import auth_mode

    s = get_settings()
    return {
        "llm": f"Azure OpenAI · {s.chat_deployment}" if s.llm_enabled else "deterministic (no LLM)",
        "llm_enabled": s.llm_enabled, "prompt_version": s.prompt_version,
        "rag": "Azure AI Search · " + s.search_index if s.search_endpoint else "local BM25",
        "memory": "Cosmos DB" if s.cosmos_endpoint else "local files",
        "storage": "Blob Storage" if (s.blob_account_url or s.blob_connection_string) else "local files",
        "github": "dry-run" if s.github_dry_run or not (s.github_token or s.github_app_id) else "GitHub App",
        "foundry": bool(s.foundry_agent_id), "auth": auth_mode(),
        "transport": "A2A + MCP over HTTP" if s.scanner_a2a_url else "in-process",
    }


@app.get("/api/scans", dependencies=[Depends(require_api_key)])
def api_scans(limit: int = 50) -> list[dict]:
    runs = get_memory().list_items("runs", min(limit, 200))
    keep = ("scan_id", "repo", "mode", "ref", "status", "created", "updated", "counts", "pr_number",
            "repo_full_name", "errors", "artifacts")
    out = []
    for r in runs:
        item = {k: r.get(k) for k in keep}
        item["decision"] = (r.get("decision") or {}).get("decision")
        out.append(item)
    return out


@app.get("/api/memory", dependencies=[Depends(require_api_key)])
def api_memory() -> dict:
    mem = get_memory()
    return {"feedback": mem.list_items("feedback", 100), "overrides": mem.list_items("overrides", 100)}


def _probe(name: str, kind: str, url: str) -> dict:
    if not url:
        return {"name": name, "kind": kind, "status": "in-process", "skills": []}
    base = url.removesuffix("/mcp").rstrip("/")
    item: dict = {"name": name, "kind": kind, "url": base, "skills": []}
    try:
        r = httpx.get(f"{base}/health", timeout=5)
        item["status"] = "healthy" if r.status_code == 200 else f"http {r.status_code}"
        if kind == "A2A agent":
            card = httpx.get(f"{base}/.well-known/agent-card.json", timeout=5).json()
            item["skills"] = [s["id"] for s in card.get("skills", [])]
            item["description"] = card.get("description", "")
            item["protocol"] = card.get("protocolVersion")
    except Exception as exc:
        item["status"] = "unreachable"
        item["error"] = str(exc)[:120]
    return item


@app.get("/api/agents", dependencies=[Depends(require_api_key)])
def api_agents() -> list[dict]:
    from concurrent.futures import ThreadPoolExecutor

    s = get_settings()
    with ThreadPoolExecutor(8) as pool:
        return list(pool.map(lambda t: _probe(t[0], t[1], getattr(s, t[2])), SERVICES))
