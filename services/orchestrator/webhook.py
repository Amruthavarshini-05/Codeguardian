"""POST /webhooks/github (Phase 10).

1. Verify X-Hub-Signature-256 over the raw body before anything else.
2. Ignore everything except pull_request opened / synchronize / reopened.
3. De-duplicate by X-GitHub-Delivery.
4. Enqueue a PR-mode scan and return 202 quickly (GitHub times out after 10 s).
"""
from __future__ import annotations

import json

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import JSONResponse

from common.config import get_settings
from common.logging import get_logger, log_event
from common.memory import get_memory
from common.security import verify_github_signature

from .jobs import submit_scan

router = APIRouter()
log = get_logger("webhook")
PR_ACTIONS = {"opened", "synchronize", "reopened"}


@router.post("/webhooks/github")
async def github_webhook(req: Request) -> JSONResponse:
    body = await req.body()
    if not verify_github_signature(get_settings().webhook_secret, body, req.headers.get("X-Hub-Signature-256")):
        raise HTTPException(status_code=401, detail="bad signature")
    event = req.headers.get("X-GitHub-Event", "")
    delivery = req.headers.get("X-GitHub-Delivery", "")
    if event == "ping":
        return JSONResponse({"status": "pong"})
    payload = json.loads(body)
    if event != "pull_request" or payload.get("action") not in PR_ACTIONS:
        return JSONResponse({"status": "ignored", "event": event, "action": payload.get("action")})
    if delivery and get_memory().seen_delivery(delivery):
        return JSONResponse({"status": "duplicate", "delivery": delivery})
    pr = payload["pull_request"]
    repo = payload["repository"]
    request = {"repo": repo["clone_url"], "ref": pr["head"]["ref"], "mode": "pr", "pr_number": pr["number"],
               "repo_full_name": repo["full_name"], "head_sha": pr["head"]["sha"]}
    scan_id = submit_scan(request, prefix=f"pr{pr['number']}")
    log_event(log, "pr scan enqueued", scan_id=scan_id, repo=repo["full_name"], pr=pr["number"], delivery=delivery)
    return JSONResponse({"status": "accepted", "scan_id": scan_id}, status_code=202)
