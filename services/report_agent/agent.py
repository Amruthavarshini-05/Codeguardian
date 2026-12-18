"""Report Generator Agent (spec 4.1, section 7).

build_report  -> groups, deduplicates, orders and explains validated findings; tags
                 new/existing/fixed against memory; produces the JSON report draft.
                 When the Report Validation Agent returned defects, it repairs the draft.
render_report -> after approval, renders HTML, PDF and JSON and stores them (Blob/local).
"""
from __future__ import annotations

import json
import os
import re
from collections import Counter

from common.a2a import AgentSpec, Skill
from common.config import get_settings
from common.logging import correlation_id
from common.memory import get_memory
from common.models import Category, Finding, Severity, sort_findings, utcnow
from common.storage import get_storage

from .render import render_html, render_pdf

_fault_counter: dict[str, int] = {}
DEFECT_DROP_CHECKS = {"paths_exist", "line_ranges", "evidence_matches", "required_fields", "no_duplicates"}


def mask_secret_evidence(f: dict) -> dict:
    if f.get("cwe") == "CWE-798":
        f["evidence"] = re.sub(r"(['\"])([^'\"]{4})[^'\"]*(['\"])", r"\1\2****\3", f.get("evidence", ""))
        f["evidence"] = re.sub(r"(AKIA[0-9A-Z]{2})[0-9A-Z]{14}", r"\1****", f["evidence"])
    return f


def overall_risk(findings: list[Finding]) -> str:
    sev = {f.severity for f in findings}
    if Severity.CRITICAL in sev:
        return "Critical"
    if Severity.MAJOR in sev:
        return "High"
    if Severity.MINOR in sev:
        return "Medium"
    return "Low"


def _summary_counts(findings: list[Finding]) -> dict:
    return {
        "by_severity": {s.value: sum(1 for f in findings if f.severity == s) for s in Severity},
        "by_category": {c.value: sum(1 for f in findings if f.category == c) for c in Category},
        "total": len(findings),
    }


def _matrix(findings: list[Finding]) -> list[dict]:
    return [{"category": c.value, **{s.value: sum(1 for f in findings if f.category == c and f.severity == s)
                                     for s in Severity}} for c in Category]


def _top_files(findings: list[Finding]) -> list[dict]:
    weight = {Severity.CRITICAL: 10, Severity.MAJOR: 5, Severity.MINOR: 2, Severity.INFO: 1}
    score: Counter = Counter()
    count: Counter = Counter()
    for f in findings:
        score[f.file_path] += weight[f.severity]
        count[f.file_path] += 1
    return [{"file": p, "risk_score": s, "findings": count[p]} for p, s in score.most_common(5)]


def build_report(payload: dict) -> dict:
    """Skill build_report. Input: scan metadata, validated/suppressed findings, defects (repair)."""
    scan_id = payload.get("scan_id", correlation_id.get())
    s = get_settings()
    defects = payload.get("defects", [])
    bad_ids = {d.get("finding_id") for d in defects if d.get("check") in DEFECT_DROP_CHECKS and d.get("finding_id")}
    dropped = []
    findings: list[Finding] = []
    seen_fp: set[str] = set()
    for raw in payload.get("findings", []):
        f = Finding(**mask_secret_evidence(dict(raw)))
        if not f.fingerprint:
            f.compute_fingerprint()
        if f.fingerprint in seen_fp or raw.get("_report_id") in bad_ids or f.fingerprint in bad_ids:
            dropped.append(f.fingerprint)
            continue
        seen_fp.add(f.fingerprint)
        findings.append(f)
    findings = sort_findings(findings)

    # new / existing / fixed against the last stored scan of this repository
    previous = get_memory().latest_findings(payload.get("repo", "")) if payload.get("mode") == "full" else []
    prev_fp = {p["fingerprint"]: p for p in previous}
    for i, f in enumerate(findings, 1):
        f.id = f"CG-{i:04d}"
        f.change_status = "existing" if f.fingerprint in prev_fp else "new"
    fixed = [{"fingerprint": fp, "title": p["title"], "file_path": p["file_path"], "start_line": p["start_line"]}
             for fp, p in prev_fp.items() if fp not in seen_fp]

    counts = _summary_counts(findings)
    by_sev = {s_: [f.id for f in findings if f.severity == s_] for s_ in Severity}
    vulns = [f for f in findings if f.cwe == "CWE-1395"]
    secrets = [f for f in findings if f.cwe == "CWE-798"]
    smells = [f for f in findings if f.category == Category.CODE_SMELL]
    notes = payload.get("scan_notes", {})
    report = {
        "report_version": "1.0",
        "scan_id": scan_id,
        "generated_at": utcnow(),
        "executive_summary": {
            "repository": payload.get("repo"), "branch": payload.get("ref"), "commit": payload.get("commit"),
            "scan_date": utcnow(), "mode": payload.get("mode", "full"),
            "pull_request": payload.get("pr_number"),
            "tools": [f"{t['tool']} ({t['status']})" for t in notes.get("tools", [])],
            "model": f"Azure OpenAI deployment '{s.chat_deployment}' (prompt {s.prompt_version})"
                     if s.llm_enabled else "deterministic analysers only (no LLM configured)",
            "overall_risk": overall_risk(findings),
            "counts": counts,
            "gate_result": payload.get("gate_result"),
        },
        "scope": {
            "files_scanned": payload.get("files_scanned", []),
            "files_skipped": payload.get("files_skipped", []),
            "tools_used": notes.get("tools", []),
            "llm_reviewed_files": notes.get("llm_files", []),
            "knowledge_sources": ["OWASP Top 10 2021", "CWE (selected)", "Python/JavaScript secure-coding guides",
                                  "Organisation coding standards", "Remediation patterns"],
            "limits": {"max_files": s.max_files, "max_llm_files": s.max_llm_files,
                       "max_tokens_per_file": s.max_tokens_per_file, "scan_timeout_seconds": s.scan_timeout,
                       "token_budget": s.token_budget},
            "prompt_injection_attempts": notes.get("injection_attempts", []),
        },
        "overview": {
            "matrix": _matrix(findings),
            "top_risky_files": _top_files(findings),
            "change": {"new": sum(1 for f in findings if f.change_status == "new"),
                       "existing": sum(1 for f in findings if f.change_status == "existing"),
                       "fixed": len(fixed)},
            "fixed_since_last_scan": fixed,
        },
        "findings": [f.model_dump(mode="json") for f in findings],
        "suppressed": [
            {"title": x["title"], "file_path": x["file_path"], "start_line": x["start_line"],
             "fingerprint": x.get("fingerprint"), "decision": x.get("suppression", {}).get("decision"),
             "user": x.get("suppression", {}).get("user"), "timestamp": x.get("suppression", {}).get("timestamp"),
             "reason": x.get("suppression", {}).get("reason", "")}
            for x in payload.get("suppressed", [])],
        "dependencies_and_secrets": {
            "vulnerable_packages": [{"id": f.id, "title": f.title, "advisories": [r for r in f.references
                                                                                if r.startswith(("CVE-", "GHSA-", "PYSEC-"))],
                                     "fix": f.suggested_fix} for f in vulns],
            "secrets": [{"id": f.id, "file_path": f.file_path, "line": f.start_line, "masked": f.evidence}
                        for f in secrets],
        },
        "code_quality": {
            "code_smells": len(smells),
            "by_kind": dict(Counter(f.title for f in smells)),
        },
        "recommendations": {
            "fix_first": by_sev[Severity.CRITICAL],
            "fix_next": by_sev[Severity.MAJOR],
            "backlog": by_sev[Severity.MINOR] + by_sev[Severity.INFO],
        },
        "validation_record": None,
        "appendix": {
            "rejected_by_code_validation": len(payload.get("rejected", [])),
            "dropped_on_repair": dropped,
            "limitations": ["Static analysis plus LLM review; no dynamic testing (DAST).",
                            "Python is the primary language; JavaScript support is partial.",
                            "Findings are advisory; branch protection and human review remain required."],
        },
    }
    _maybe_inject_fault(scan_id, report)
    return {"report": report}


def _maybe_inject_fault(scan_id: str, report: dict) -> None:
    """Test hook for the Phase 6/8 checkpoints (CG_FAULT_INJECT=corrupt_report|corrupt_report_once)."""
    mode = os.environ.get("CG_FAULT_INJECT", "")
    if not mode.startswith("corrupt_report") or not report["findings"]:
        return
    n = _fault_counter.get(scan_id, 0)
    _fault_counter[scan_id] = n + 1
    if mode == "corrupt_report_once" and n > 0:
        return
    report["findings"][0]["file_path"] = "app/does_not_exist.py"
    report["executive_summary"]["counts"]["by_severity"]["critical"] += 3


def render_report(payload: dict) -> dict:
    """Skill render_report: approved report -> HTML, PDF, JSON in storage."""
    report = payload["report"]
    scan_id = report["scan_id"]
    store = get_storage()
    html = render_html(report)
    pdf = render_pdf(report)
    names = {}
    for ext, data in (("json", json.dumps(report, indent=2).encode()), ("html", html.encode()), ("pdf", pdf)):
        name = f"{scan_id}/report.{ext}"
        store.save(name, data)
        names[ext] = name
    return {"artifacts": names, "pdf_bytes": len(pdf)}


SPEC = AgentSpec(
    name="report-agent",
    description="Groups, deduplicates and explains validated findings and builds HTML, PDF and JSON reports.",
    skills=[Skill("build_report", "Build report", "Build or repair the report draft.", build_report, ["report"]),
            Skill("render_report", "Render report", "Render and store an approved report.", render_report,
                  ["report"])],
)

