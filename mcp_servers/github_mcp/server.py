"""github-mcp: GitHub pull-request tools (spec 4.7, Phase 3 and 10).

Read tools: get_pr_files, get_pr_diff.  Write tools: create_check_run, update_check_run,
submit_review, post_comment.  Auth: GitHub App installation token (recommended, minimal
permissions: pull requests RW, checks RW, contents R) or GITHUB_TOKEN for testing.
With no credentials the server runs in DRY-RUN mode: writes are recorded to
<CG_DATA_DIR>/github_dryrun.jsonl so the PR gate can be demonstrated offline.
"""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

import httpx
from mcp.server.fastmcp import FastMCP

from common.config import get_settings
from common.models import utcnow

mcp = FastMCP("github-mcp", host="0.0.0.0", stateless_http=True, json_response=True)
_token_cache: dict[str, tuple[str, float]] = {}


def _dry_run() -> bool:
    s = get_settings()
    return s.github_dry_run or not (s.github_token or (s.github_app_id and s.github_private_key))


def _record(action: str, payload: dict) -> dict:
    p = Path(get_settings().data_dir) / "github_dryrun.jsonl"
    p.parent.mkdir(parents=True, exist_ok=True)
    entry = {"ts": utcnow(), "action": action, **payload}
    with p.open("a") as fh:
        fh.write(json.dumps(entry) + "\n")
    return {"dry_run": True, "id": int(time.time() * 1000) % 10**9, **payload}


def _app_jwt() -> str:
    import jwt

    s = get_settings()
    now = int(time.time())
    key = s.github_private_key.replace("\\n", "\n")
    return jwt.encode({"iat": now - 60, "exp": now + 540, "iss": s.github_app_id}, key, algorithm="RS256")


def _token(repo_full_name: str) -> str:
    s = get_settings()
    if s.github_token and not s.github_app_id:
        return s.github_token
    cached = _token_cache.get(repo_full_name)
    if cached and cached[1] > time.time() + 60:
        return cached[0]
    hdr = {"Authorization": f"Bearer {_app_jwt()}", "Accept": "application/vnd.github+json"}
    inst = s.github_installation_id or str(
        httpx.get(f"{s.github_api}/repos/{repo_full_name}/installation", headers=hdr, timeout=20).json()["id"])
    r = httpx.post(f"{s.github_api}/app/installations/{inst}/access_tokens", headers=hdr, timeout=20)
    r.raise_for_status()
    tok = r.json()["token"]
    _token_cache[repo_full_name] = (tok, time.time() + 3000)
    return tok


def _gh(method: str, repo_full_name: str, path: str, accept: str = "application/vnd.github+json",
        **kw) -> httpx.Response:
    s = get_settings()
    headers = {"Authorization": f"Bearer {_token(repo_full_name)}", "Accept": accept,
               "X-GitHub-Api-Version": "2022-11-28"}
    r = httpx.request(method, f"{s.github_api}/repos/{repo_full_name}{path}", headers=headers, timeout=30, **kw)
    r.raise_for_status()
    return r


@mcp.tool()
def get_pr_files(repo_full_name: str, pr_number: int) -> list[dict]:
    """Changed files of a PR: filename, status, additions, deletions, patch."""
    if _dry_run():
        return []
    files, page = [], 1
    while True:
        batch = _gh("GET", repo_full_name, f"/pulls/{pr_number}/files", params={"per_page": 100, "page": page}).json()
        files += [{k: f.get(k) for k in ("filename", "status", "additions", "deletions", "patch")} for f in batch]
        if len(batch) < 100 or page >= 30:
            return files
        page += 1


@mcp.tool()
def get_pr_diff(repo_full_name: str, pr_number: int) -> str:
    """Unified diff of a PR."""
    if _dry_run():
        return ""
    return _gh("GET", repo_full_name, f"/pulls/{pr_number}", accept="application/vnd.github.v3.diff").text


@mcp.tool()
def create_check_run(repo_full_name: str, head_sha: str, name: str = "CodeGuardian AI",
                     details_url: str = "") -> dict:
    """Create a check run in_progress for the PR head commit."""
    body = {"name": name, "head_sha": head_sha, "status": "in_progress", "started_at": utcnow()}
    if details_url:
        body["details_url"] = details_url
    if _dry_run():
        return _record("create_check_run", {"repo": repo_full_name, **body})
    return {"id": _gh("POST", repo_full_name, "/check-runs", json=body).json()["id"]}


@mcp.tool()
def update_check_run(repo_full_name: str, check_run_id: int, conclusion: str, title: str, summary: str,
                     annotations: list[dict] | None = None, details_url: str = "") -> dict:
    """Complete a check run (success|failure|neutral) with summary and line annotations."""
    ann = (annotations or [])[:50]  # GitHub accepts at most 50 per request
    body = {"status": "completed", "conclusion": conclusion, "completed_at": utcnow(),
            "output": {"title": title[:255], "summary": summary[:65000], "annotations": ann}}
    if details_url:
        body["details_url"] = details_url
    if _dry_run():
        return _record("update_check_run", {"repo": repo_full_name, "check_run_id": check_run_id, **body})
    _gh("PATCH", repo_full_name, f"/check-runs/{check_run_id}", json=body)
    return {"id": check_run_id, "conclusion": conclusion}


@mcp.tool()
def submit_review(repo_full_name: str, pr_number: int, event: str, body: str, commit_id: str = "") -> dict:
    """Submit a PR review: APPROVE, REQUEST_CHANGES or COMMENT."""
    if event not in {"APPROVE", "REQUEST_CHANGES", "COMMENT"}:
        raise ValueError("invalid review event")
    payload = {"event": event, "body": body[:65000]}
    if commit_id:
        payload["commit_id"] = commit_id
    if _dry_run():
        return _record("submit_review", {"repo": repo_full_name, "pr": pr_number, **payload})
    return {"id": _gh("POST", repo_full_name, f"/pulls/{pr_number}/reviews", json=payload).json()["id"]}


@mcp.tool()
def post_comment(repo_full_name: str, pr_number: int, body: str) -> dict:
    """Post a conversation comment on the PR."""
    if _dry_run():
        return _record("post_comment", {"repo": repo_full_name, "pr": pr_number, "body": body})
    return {"id": _gh("POST", repo_full_name, f"/issues/{pr_number}/comments", json={"body": body[:65000]}).json()["id"]}


if __name__ == "__main__":
    from common.mcp_runtime import serve

    serve(mcp, "github-mcp", int(os.environ.get("PORT", "8000")))
