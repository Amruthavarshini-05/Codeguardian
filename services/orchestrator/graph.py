"""Orchestrator workflow (spec 4.8, Phase 8): a LangGraph state machine.

prepare_repo -> scan (fan-out per file group via Send, merged by reducer) -> validate_findings
-> build_report -> validate_report --approved--> decide_pr (PR) / publish (full)
                                  --defects & retries left--> build_report
                                  --otherwise--> fail (fail closed)
decide_pr -> publish -> (blocked PR) human_review [interrupt; resumes with a reviewer decision]
Every agent is reached through A2A (`call_agent`), every tool through MCP.
"""
from __future__ import annotations

import operator
import re
import sqlite3
import time
from collections import defaultdict
from collections.abc import Callable
from functools import lru_cache, wraps
from pathlib import Path
from typing import Annotated, Any, TypedDict

from langgraph.errors import GraphBubbleUp
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, Send, interrupt

from common.a2a import call_agent
from common.config import get_settings
from common.gate_policy import decide
from common.logging import correlation_id, get_logger, log_event
from common.mcp_runtime import MCPToolClient
from common.memory import get_memory
from common.models import Finding, utcnow
from common.telemetry import metric, span

from .links import report_link

log = get_logger("orchestrator")


class ScanState(TypedDict, total=False):
    scan_id: str
    repo: str
    ref: str
    mode: str  # full | pr
    pr_number: int | None
    repo_full_name: str | None
    head_sha: str | None
    changed_files: list[str]
    neighbours: list[str]
    handle: str
    commit: str
    file_inventory: list[dict]
    files_skipped: list[dict]
    file_groups: list[list[dict]]
    candidate_findings: Annotated[list, operator.add]  # reducer merges parallel scan branches
    scan_notes: Annotated[list, operator.add]
    validated_findings: list
    rejected: list
    suppressed: list
    report_draft: dict
    report_status: str
    report_validation: dict
    retry_count: int
    decision: dict
    check_run_id: int | None
    artifacts: dict
    override: dict
    status: str
    errors: Annotated[list, operator.add]
    deadline: float


def _update_run(state: dict, **fields: Any) -> None:
    mem = get_memory()
    run = mem.get_run(state["scan_id"]) or {"scan_id": state["scan_id"], "created": utcnow()}
    run.update({"repo": state.get("repo"), "mode": state.get("mode"), "ref": state.get("ref"),
                "pr_number": state.get("pr_number"), "repo_full_name": state.get("repo_full_name"),
                "updated": utcnow(), **fields})
    mem.save_run(run)


def node(name: str) -> Callable:
    """Wrap a node: correlation id, tracing, time budget, and errors captured into state."""
    def deco(fn: Callable) -> Callable:
        @wraps(fn)
        def wrapper(state: dict) -> dict:
            correlation_id.set(state.get("scan_id", "-"))
            if state.get("errors") and name not in {"fail", "publish_failure"}:
                return {}
            if state.get("deadline") and time.time() > state["deadline"] and name not in {"fail", "human_review"}:
                return {"errors": [f"{name}: global scan time budget exceeded"]}
            try:
                with span(f"node.{name}"):
                    if name not in {"scan", "human_review"}:  # keep run status stable while paused
                        _update_run(state, status=f"running:{name}")
                    return fn(state)
            except GraphBubbleUp:  # interrupts (human-in-the-loop) must propagate
                raise
            except Exception as exc:
                log.exception("node %s failed", name)
                return {"errors": [f"{name}: {exc}"]}
        return wrapper
    return deco


# --------------------------------------------------------------------------- nodes
@node("prepare_repo")
def prepare_repo(state: ScanState) -> dict:
    s = get_settings()
    repo = MCPToolClient("repo")
    out: dict[str, Any] = {"retry_count": 0, "deadline": time.time() + s.scan_timeout}
    if state["mode"] == "pr" and state.get("repo_full_name") and state.get("head_sha"):
        check = MCPToolClient("github").call("create_check_run", repo_full_name=state["repo_full_name"],
                                             head_sha=state["head_sha"], name="CodeGuardian AI",
                                             details_url=report_link(state["scan_id"], "html"))
        out["check_run_id"] = check.get("id")
    ref = state.get("head_sha") if state["mode"] == "pr" and state.get("head_sha") else state.get("ref", "main")
    cloned = repo.call("clone_repo", repo=state["repo"], ref=ref, scan_id=state["scan_id"])
    handle = cloned["handle"]
    inv = repo.call("file_inventory", repo=handle)
    files, skipped = inv["files"], inv["skipped"]
    if state["mode"] == "pr":
        changed = state.get("changed_files") or []
        if not changed and state.get("repo_full_name"):
            pr_files = MCPToolClient("github").call("get_pr_files", repo_full_name=state["repo_full_name"],
                                                    pr_number=state["pr_number"])
            changed = [f["filename"] for f in pr_files if f.get("status") != "removed"]
        neighbours = find_neighbours(repo, handle, changed)
        keep = set(changed) | set(neighbours)
        files = [f for f in files if f["path"] in keep]
        out.update(changed_files=changed, neighbours=neighbours)
    groups: dict[str, list[dict]] = defaultdict(list)
    for f in files:
        groups[f["path"].split("/")[0] if "/" in f["path"] else "."].append(f)
    file_groups = []
    for _, fs in sorted(groups.items()):
        for i in range(0, len(fs), s.file_group_size):
            file_groups.append(fs[i:i + s.file_group_size])
    metric("files_in_scope", len(files), mode=state["mode"])
    out.update(handle=handle, commit=cloned["commit"], file_inventory=files, files_skipped=skipped,
               file_groups=file_groups or [[]])
    return out


def find_neighbours(repo: MCPToolClient, handle: str, changed: list[str], limit: int = 10) -> list[str]:
    """Files that import a changed module (the diff may affect shared functions)."""
    mods = {p[:-3].replace("/", ".") for p in changed if p.endswith(".py") and not p.endswith("__init__.py")}
    found: list[str] = []
    for m in mods:
        leaf = re.escape(m.rsplit(".", 1)[-1])
        pkg = re.escape(m)
        query = rf"^\s*(from\s+{pkg}\s+import|import\s+{pkg}\b|from\s+\S+\s+import\s+.*\b{leaf}\b)"
        hits = repo.call("search_code", repo=handle, query=query, pattern="**/*.py", max_results=20)
        found += [h["path"] for h in hits if h["path"] not in changed]
    return sorted(set(found))[:limit]


def route_fanout(state: ScanState) -> list[Send] | str:
    if state.get("errors"):
        return "fail"
    common_ = {k: state.get(k) for k in ("scan_id", "handle", "mode", "changed_files", "neighbours", "deadline")}
    return [Send("scan", {**common_, "group": g, "first": i == 0}) for i, g in enumerate(state["file_groups"])]


@node("scan")
def scan(state: dict) -> dict:
    """One fan-out branch: scan a file group through the Scanner Agent (A2A)."""
    payload = {"scan_id": state["scan_id"], "handle": state["handle"], "files": state["group"],
               "include_repo_checks": state["first"], "language": "python"}
    if state["mode"] == "pr":
        payload.update(changed_files=state.get("changed_files", []), neighbours=state.get("neighbours", []))
        res = call_agent("scanner-agent", "scan_diff", payload) if state["first"] or state["group"] else {"findings": []}
    else:
        res = call_agent("scanner-agent", "scan_files", payload)
    return {"candidate_findings": res["findings"], "scan_notes": [res.get("notes", {})]}


@node("validate_findings")
def validate_findings(state: ScanState) -> dict:
    res = call_agent("validator-agent", "validate_findings",
                     {"scan_id": state["scan_id"], "handle": state["handle"], "repo": state["repo"],
                      "findings": state.get("candidate_findings", []), "language": "python"})
    return {"validated_findings": res["validated"], "rejected": res["rejected"], "suppressed": res["suppressed"]}


def _merged_notes(state: ScanState) -> dict:
    notes = state.get("scan_notes", [])
    tools: dict[str, dict] = {}
    for n in notes:
        for t in n.get("tools", []):
            if t["tool"] not in tools or t["status"] == "ok":
                tools[t["tool"]] = t
    return {"tools": list(tools.values()), "llm_files": [f for n in notes for f in n.get("llm_files", [])],
            "injection_attempts": [dict(t) for t in sorted({tuple(sorted(a.items())) for n in notes
                                                            for a in n.get("injection_attempts", [])})]}


@node("build_report")
def build_report(state: ScanState) -> dict:
    defects = (state.get("report_validation") or {}).get("defects", [])
    retry = state.get("retry_count", 0) + (1 if defects else 0)
    findings = state.get("validated_findings", [])
    # map report ids back to fingerprints so the generator can drop the defective entries
    draft = state.get("report_draft") or {}
    id_to_fp = {f["id"]: f["fingerprint"] for f in draft.get("findings", [])}
    defects = [{**d, "finding_id": id_to_fp.get(d.get("finding_id"), d.get("finding_id"))} for d in defects]
    res = call_agent("report-agent", "build_report", {
        "scan_id": state["scan_id"], "repo": state["repo"], "ref": state.get("ref"), "commit": state.get("commit"),
        "mode": state["mode"], "pr_number": state.get("pr_number"), "findings": findings,
        "suppressed": state.get("suppressed", []), "rejected": state.get("rejected", []),
        "files_scanned": [f["path"] for f in state.get("file_inventory", [])],
        "files_skipped": state.get("files_skipped", []), "scan_notes": _merged_notes(state), "defects": defects})
    return {"report_draft": res["report"], "retry_count": retry}


@node("validate_report")
def validate_report(state: ScanState) -> dict:
    res = call_agent("report-validator-agent", "validate_report",
                     {"scan_id": state["scan_id"], "handle": state["handle"], "report": state["report_draft"]})
    log_event(log, "report validation", status=res["status"], defects=len(res["defects"]),
              attempt=state.get("retry_count", 0) + 1)
    return {"report_status": res["status"], "report_validation": res}


def route_after_report_check(state: ScanState) -> str:
    if state.get("errors"):
        return "fail"
    if state.get("report_status") == "approved":
        return "decide_pr" if state["mode"] == "pr" else "publish"
    return "build_report" if state.get("retry_count", 0) < get_settings().max_report_retries else "fail"


@node("decide_pr")
def decide_pr(state: ScanState) -> dict:
    res = call_agent("pr-gate-agent", "decide_pr", {"findings": state.get("validated_findings", [])})
    metric("gate_decision", 1, decision=res["decision"])
    return {"decision": res}


def _finalise_report(state: ScanState) -> dict:
    report = dict(state["report_draft"])
    v = state.get("report_validation") or {}
    report["validation_record"] = {"status": v.get("status"), "engine": v.get("engine"), "checks": v.get("checks", []),
                                   "warnings": v.get("warnings", []), "attempts": state.get("retry_count", 0) + 1}
    if state.get("decision"):
        d = state["decision"]
        report["executive_summary"]["gate_result"] = {"decision": d["decision"], "reason": d["reason"]}
    return report


@node("publish")
def publish(state: ScanState) -> dict:
    report = _finalise_report(state)
    art = call_agent("report-agent", "render_report", {"report": report})["artifacts"]
    links = {ext: report_link(state["scan_id"], ext) for ext in art}
    if state["mode"] == "full":  # baseline for new/existing/fixed tagging and semantic memory
        get_memory().save_findings(state["repo"], state["scan_id"], report["findings"])
    out: dict[str, Any] = {"artifacts": links, "status": "completed"}
    if state["mode"] == "pr":
        if state.get("repo_full_name"):
            call_agent("pr-gate-agent", "publish_result", {
                "repo_full_name": state["repo_full_name"], "pr_number": state["pr_number"],
                "head_sha": state.get("head_sha", ""), "check_run_id": state.get("check_run_id"),
                "decision": state["decision"], "report_url": links["html"]})
        out["status"] = "approved" if state["decision"]["decision"] == "APPROVE" else "blocked"
    counts = report["executive_summary"]["counts"]
    _update_run(state, status=out["status"], artifacts=links, counts=counts, decision=state.get("decision"),
                commit=state.get("commit"), errors=[])
    metric("scan_completed", 1, mode=state["mode"], status=out["status"])
    return out


def route_after_publish(state: ScanState) -> str:
    if state.get("errors"):
        return "fail"
    if state["mode"] == "pr" and state.get("status") == "blocked":
        return "human_review"
    return END


@node("human_review")
def human_review(state: ScanState) -> dict:
    """Pauses the run (checkpointed) until an authorised reviewer resumes it with a decision."""
    answer = interrupt({"scan_id": state["scan_id"], "question": "PR blocked. Approve with override?",
                        "blocking": len(state["decision"].get("blocking", []))})
    record = {"scan_id": state["scan_id"], "reviewer": answer["reviewer"], "reason": answer["reason"],
              "approve": bool(answer.get("approve")), "timestamp": utcnow(), "pr_number": state.get("pr_number"),
              "decision_before": state["decision"]["decision"]}
    get_memory().save_override(state["repo"], record)
    if record["approve"] and state.get("repo_full_name"):
        call_agent("pr-gate-agent", "publish_result", {
            "repo_full_name": state["repo_full_name"], "pr_number": state["pr_number"],
            "head_sha": state.get("head_sha", ""), "check_run_id": state.get("check_run_id"),
            "decision": state["decision"], "report_url": state.get("artifacts", {}).get("html", ""),
            "override": record})
    status = "overridden" if record["approve"] else "blocked"
    _update_run(state, status=status, override=record)
    return {"override": record, "status": status}


@node("fail")
def fail(state: ScanState) -> dict:
    errors = state.get("errors") or []
    if not errors and state.get("report_status") == "defects":
        errors = [f"report validation failed after {state.get('retry_count', 0)} rebuild(s)"]
    reason = "; ".join(errors)[:500]
    decision = decide([], scan_ok=not state.get("errors"), report_ok=False, error=reason).as_dict()
    if state.get("mode") == "pr" and state.get("repo_full_name"):
        try:
            call_agent("pr-gate-agent", "publish_result", {
                "repo_full_name": state["repo_full_name"], "pr_number": state["pr_number"],
                "head_sha": state.get("head_sha", ""), "check_run_id": state.get("check_run_id"),
                "decision": decision, "report_url": ""})
        except Exception as exc:
            log.error("could not publish failure check: %s", exc)
    _update_run(state, status="failed", errors=errors, decision=decision)
    metric("scan_failed", 1, mode=state.get("mode"))
    return {"status": "failed", "decision": decision, "errors": [] if state.get("errors") else errors}


def route_ok(next_node: str) -> Callable[[ScanState], str]:
    def _r(state: ScanState) -> str:
        return "fail" if state.get("errors") else next_node
    return _r


# --------------------------------------------------------------------------- graph
def build_graph(checkpointer: Any = None):
    g = StateGraph(ScanState)
    for name, fn in [("prepare_repo", prepare_repo), ("scan", scan), ("validate_findings", validate_findings),
                     ("build_report", build_report), ("validate_report", validate_report), ("decide_pr", decide_pr),
                     ("publish", publish), ("human_review", human_review), ("fail", fail)]:
        g.add_node(name, fn)
    g.add_edge(START, "prepare_repo")
    g.add_conditional_edges("prepare_repo", route_fanout, ["scan", "fail"])
    g.add_edge("scan", "validate_findings")
    g.add_conditional_edges("validate_findings", route_ok("build_report"), ["build_report", "fail"])
    g.add_conditional_edges("build_report", route_ok("validate_report"), ["validate_report", "fail"])
    g.add_conditional_edges("validate_report", route_after_report_check,
                            {"decide_pr": "decide_pr", "publish": "publish", "build_report": "build_report",
                             "fail": "fail"})
    g.add_conditional_edges("decide_pr", route_ok("publish"), ["publish", "fail"])
    g.add_conditional_edges("publish", route_after_publish, {"human_review": "human_review", "fail": "fail", END: END})
    g.add_edge("human_review", END)
    g.add_edge("fail", END)
    return g.compile(checkpointer=checkpointer)


@lru_cache(maxsize=1)
def get_checkpointer() -> Any:
    """Durable checkpoints (SQLite on a mounted Azure Files share in Container Apps)."""
    try:
        from langgraph.checkpoint.sqlite import SqliteSaver

        path = Path(get_settings().data_dir) / "checkpoints.sqlite"
        path.parent.mkdir(parents=True, exist_ok=True)
        return SqliteSaver(sqlite3.connect(str(path), check_same_thread=False))
    except ImportError:  # pragma: no cover
        from langgraph.checkpoint.memory import MemorySaver

        return MemorySaver()


@lru_cache(maxsize=1)
def get_app():
    return build_graph(get_checkpointer())


def run_scan(scan_id: str, request: dict) -> dict:
    """Run the workflow for one request (thread per scan or PR)."""
    correlation_id.set(scan_id)
    state = {"scan_id": scan_id, "repo": request["repo"], "ref": request.get("ref", "main"),
             "mode": request.get("mode", "full"), "pr_number": request.get("pr_number"),
             "repo_full_name": request.get("repo_full_name"), "head_sha": request.get("head_sha"),
             "changed_files": request.get("changed_files") or [], "candidate_findings": [], "scan_notes": [],
             "errors": []}
    _update_run(state, status="queued")
    started = time.time()
    result = get_app().invoke(state, config={"configurable": {"thread_id": scan_id}, "recursion_limit": 60})
    metric("scan_duration_seconds", round(time.time() - started, 2), mode=state["mode"])
    return result


def resume_with_override(scan_id: str, reviewer: str, reason: str, approve: bool = True) -> dict:
    correlation_id.set(scan_id)
    return get_app().invoke(Command(resume={"reviewer": reviewer, "reason": reason, "approve": approve}),
                            config={"configurable": {"thread_id": scan_id}})


def findings_from(state: dict) -> list[Finding]:
    return [Finding(**f) for f in state.get("report_draft", {}).get("findings", [])]
