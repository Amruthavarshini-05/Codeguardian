"""Command-line entry point (single process; agents and MCP tools in-process unless
*_A2A_URL / *_MCP_URL are set).

  python -m services.orchestrator.cli scan evaluation/seeded_repo
  python -m services.orchestrator.cli scan evaluation/seeded_repo --mode pr --changed app/db/users.py
  python -m services.orchestrator.cli feedback <repo> <fingerprint> false_positive --user alice --reason "test data"
  python -m services.orchestrator.cli override <scan_id> --reviewer lead --reason "hotfix, ticket SEC-12"
"""
from __future__ import annotations

import argparse
import json
import os
import uuid

from common.memory import get_memory
from common.models import Feedback

from .graph import resume_with_override, run_scan


def main() -> None:
    ap = argparse.ArgumentParser(prog="codeguardian")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan")
    sc.add_argument("repo")
    sc.add_argument("--ref", default="main")
    sc.add_argument("--mode", choices=["full", "pr"], default="full")
    sc.add_argument("--changed", default="", help="comma-separated changed files (PR mode, local)")
    sc.add_argument("--scan-id", default="")
    fb = sub.add_parser("feedback")
    fb.add_argument("repo")
    fb.add_argument("fingerprint")
    fb.add_argument("decision", choices=["false_positive", "accepted_risk", "fixed"])
    fb.add_argument("--user", required=True)
    fb.add_argument("--reason", default="")
    ov = sub.add_parser("override")
    ov.add_argument("scan_id")
    ov.add_argument("--reviewer", required=True)
    ov.add_argument("--reason", required=True)
    ov.add_argument("--reject", action="store_true")
    a = ap.parse_args()

    if a.cmd == "scan":
        scan_id = a.scan_id or f"{a.mode}-{uuid.uuid4().hex[:10]}"
        req = {"repo": a.repo, "ref": a.ref, "mode": a.mode,
               "changed_files": [c for c in a.changed.split(",") if c]}
        if a.mode == "pr":  # local PR simulation: GitHub writes go to the dry-run log
            os.environ["GITHUB_DRY_RUN"] = "true"
            from common.config import reset_settings

            reset_settings()
            req.update(pr_number=1, repo_full_name="local/demo", head_sha="0" * 40)
        st = run_scan(scan_id, req)
        out = {"scan_id": scan_id, "status": st.get("status"), "errors": st.get("errors"),
               "counts": (st.get("report_draft") or {}).get("executive_summary", {}).get("counts"),
               "decision": (st.get("decision") or {}).get("decision"), "reports": st.get("artifacts")}
        print(json.dumps(out, indent=2))
    elif a.cmd == "feedback":
        get_memory().add_feedback(Feedback(repo=a.repo, fingerprint=a.fingerprint, decision=a.decision,
                                           user=a.user, reason=a.reason))
        print("recorded")
    elif a.cmd == "override":
        st = resume_with_override(a.scan_id, a.reviewer, a.reason, approve=not a.reject)
        print(json.dumps({"status": st.get("status"), "override": st.get("override")}, indent=2))


if __name__ == "__main__":
    main()
