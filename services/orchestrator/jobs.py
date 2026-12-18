"""Background execution of workflow runs (bounded worker pool)."""
from __future__ import annotations

import os
import uuid
from concurrent.futures import ThreadPoolExecutor

from common.logging import get_logger

from .graph import resume_with_override, run_scan

log = get_logger("jobs")
_pool = ThreadPoolExecutor(max_workers=int(os.environ.get("MAX_CONCURRENT_SCANS", "4")))


def new_scan_id(prefix: str = "scan") -> str:
    return f"{prefix}-{uuid.uuid4().hex[:12]}"


def _safe_run(scan_id: str, request: dict) -> None:
    try:
        run_scan(scan_id, request)
    except Exception as exc:  # graph already fails closed; this guards the worker thread
        log.exception("scan %s crashed", scan_id)
        try:
            from common.memory import get_memory
            from common.models import utcnow

            run = get_memory().get_run(scan_id) or {"scan_id": scan_id, "repo": request.get("repo", "")}
            run.update(status="failed", errors=[f"crashed: {exc}"[:500]], updated=utcnow())
            get_memory().save_run(run)
        except Exception:
            log.exception("could not record failure for %s", scan_id)


def submit_scan(request: dict, prefix: str = "scan") -> str:
    scan_id = new_scan_id(prefix)
    _pool.submit(_safe_run, scan_id, request)
    return scan_id


def submit_override(scan_id: str, reviewer: str, reason: str, approve: bool) -> None:
    _pool.submit(resume_with_override, scan_id, reviewer, reason, approve)
