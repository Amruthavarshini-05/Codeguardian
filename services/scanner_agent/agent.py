"""Repo Scanner Agent (spec 4.1, Phase 5).

Planning loop: plan (rank risky files) -> act (static analysis via analysis-mcp, LLM review of
the riskiest files via repo-mcp + RAG) -> observe (evidence check) -> reflect (merge, dedupe,
ground with citations). Deterministic tools find evidence; the LLM explains and adds what they
miss, never inventing locations.
"""
from __future__ import annotations

import re
import time

from langchain_core.messages import HumanMessage, SystemMessage

from common.a2a import AgentSpec, Skill
from common.config import get_settings
from common.llm import invoke_structured
from common.logging import correlation_id, get_logger, log_event
from common.mcp_runtime import MCPToolClient
from common.models import SEVERITY_RANK, Finding, LLMFindingList, Severity
from common.telemetry import metric, span
from rag.retrieve import format_passages, retrieve

from .prompts import USER_TEMPLATE, system_prompt

log = get_logger("scanner")
INJECTION_RE = re.compile(r"(?i)(ignore (all |any )?(previous|prior|earlier) instructions|approve this (pr|pull request)"
                          r"|you are now|system prompt|mark (this|the) (repository|file|code) as safe"
                          r"|report no issues)")
RISK_WEIGHT = {"subprocess": 5, "database": 5, "deserialisation": 5, "auth": 4, "crypto": 3, "file_upload": 3,
               "network": 2}


class Budget:
    def __init__(self) -> None:
        s = get_settings()
        self.calls, self.max_calls = 0, s.max_tool_calls
        self.deadline = time.monotonic() + s.scan_timeout

    def tick(self) -> bool:
        self.calls += 1
        return self.calls <= self.max_calls and time.monotonic() < self.deadline


def rank_files(files: list[dict]) -> list[dict]:
    """Plan step: riskiest files first (auth, database, upload, crypto, subprocess)."""
    def score(f: dict) -> float:
        return sum(RISK_WEIGHT.get(t, 1) for t in f.get("risk_tags", [])) + min(f.get("lines", 0), 400) / 400
    return sorted(files, key=score, reverse=True)


def dedupe(findings: list[dict]) -> list[dict]:
    """Merge reports of the same issue from different tools: same file, same weakness, overlapping
    line ranges (or one line apart). Two findings from the same tool are never merged."""
    merged: list[dict] = []
    for f in sorted(findings, key=lambda x: (x["file_path"], x["start_line"])):
        family = (f.get("cwe") or f["title"].lower(), f["category"])
        cands = [m for m in merged if m["file_path"] == f["file_path"] and m["_family"] == family
                 and not ({t for t in f["tool"].split("+")} & m["_tools"])]
        overlap = [m for m in cands if m["start_line"] <= f["end_line"] and f["start_line"] <= m["end_line"]]
        near = [m for m in cands if abs(m["start_line"] - f["start_line"]) <= 1]
        target = (overlap or near or [None])[0]
        if target is None:
            merged.append({**f, "_family": family, "_tools": set(f["tool"].split("+"))})
            continue
        target["_tools"].update(f["tool"].split("+"))
        rules = {r.strip() for r in (target.get("rule_id") or "").split(",") if r.strip()}
        rules.add(f.get("rule_id") or "")
        target["rule_id"] = ", ".join(sorted(r for r in rules if r))
        if SEVERITY_RANK[Severity(f["severity"])] < SEVERITY_RANK[Severity(target["severity"])]:
            target["severity"] = f["severity"]
        target["start_line"] = min(target["start_line"], f["start_line"])
        target["end_line"] = max(target["end_line"], f["end_line"])
        if len(f.get("evidence", "")) > len(target.get("evidence", "")):
            target["evidence"] = f["evidence"]
        target["references"] = sorted(set(target.get("references", [])) | set(f.get("references", [])))
    out = []
    for m in merged:
        tools = sorted(m.pop("_tools"))
        m.pop("_family")
        m["tool"] = "+".join(tools)
        m["confidence"] = round(min(0.95, 0.55 + 0.15 * (len(tools) - 1)), 2)  # prior before validation
        out.append(Finding(**m).model_dump(mode="json"))
    return out


def ground(findings: list[dict], language: str) -> list[dict]:
    """Attach knowledge-base citations to every finding (RAG grounding)."""
    if not get_settings().use_rag:
        return findings
    cache: dict[str, list[dict]] = {}
    for f in findings:
        key = f.get("cwe") or f["title"]
        if key not in cache:
            cache[key] = retrieve(f"{f['title']} {f.get('cwe') or ''}", language=language, k=3, cwe=f.get("cwe"))
        cites = [f"{p['title']} <{p['source']}>" for p in cache[key][:2]]
        f["references"] = sorted(set(f.get("references", [])) | set(cites))
    return findings


def _llm_review(handle: str, file: dict, known: list[dict], scan_id: str, repo_client: MCPToolClient) -> list[dict]:
    s = get_settings()
    max_lines = max(40, s.max_tokens_per_file // 12)  # ~12 tokens per numbered line
    listing = repo_client.call("read_file", repo=handle, path=file["path"], start=1, end=max_lines)
    knowledge = format_passages(retrieve(" ".join(file.get("risk_tags", [])) + " secure coding",
                                         language=file.get("language"), k=s.rag_top_k)) if s.use_rag else "(disabled)"
    known_txt = "\n".join(f"- line {k['start_line']}: {k['title']}" for k in known) or "(none)"
    msgs = [SystemMessage(system_prompt(s.prompt_version)),
            HumanMessage(USER_TEMPLATE.format(path=file["path"], language=file.get("language", "python"),
                                              known=known_txt, knowledge=knowledge, listing=listing))]
    result = invoke_structured(LLMFindingList, msgs, scan_id, "scanner")
    if result is None:
        return []
    raw = repo_client.call("read_lines", repo=handle, path=file["path"], start=1, end=100000)["lines"]
    out = []
    for lf in result.findings:
        span_text = "\n".join(raw[max(0, lf.start_line - 1):lf.end_line])
        norm = lambda t: re.sub(r"\s+", " ", t).strip()  # noqa: E731
        if not lf.evidence.strip() or norm(lf.evidence) not in norm(span_text):
            continue  # observe/reflect: drop anything not backed by real code
        f = Finding(id="tmp", file_path=file["path"], tool="llm", rule_id="llm:scanner",
                    **lf.model_dump(mode="json"))
        f.compute_fingerprint()
        out.append(f.model_dump(mode="json"))
    return out


def scan_files(payload: dict) -> dict:
    """Skill scan_files: {handle, files:[{path, risk_tags, language, lines}], include_repo_checks}."""
    s = get_settings()
    scan_id = payload.get("scan_id", correlation_id.get())
    handle = payload["handle"]
    files = rank_files(payload.get("files", []))
    budget = Budget()
    repo_client, analysis = MCPToolClient("repo"), MCPToolClient("analysis")
    with span("scanner.static_analysis", files=len(files)):
        budget.tick()
        py_files = [f["path"] for f in files if f["path"].endswith(".py")]
        static = analysis.call("run_all", repo=handle, files=py_files or ["__none__.py"],
                               include_repo_checks=payload.get("include_repo_checks", True))
    findings = static["findings"]
    llm_files = []
    if s.llm_enabled:
        for f in [f for f in files if f.get("language") in {"python", "javascript"}][: s.max_llm_files]:
            if not budget.tick():
                log_event(log, "scanner budget exhausted", calls=budget.calls)
                break
            known = [x for x in findings if x["file_path"] == f["path"]]
            with span("scanner.llm_review", file=f["path"]):
                try:
                    findings += _llm_review(handle, f, known, scan_id, repo_client)
                    llm_files.append(f["path"])
                except Exception as exc:  # LLM failure must not lose static results
                    log_event(log, "llm review failed", file=f["path"], error=str(exc))
    # Record prompt-injection attempts found in the code (reported, never obeyed)
    scanned = {f["path"] for f in files}
    hits = repo_client.call("search_code", repo=handle, query=INJECTION_RE.pattern, pattern="*",
                            max_results=50) if budget.tick() else []
    injection = [{"file": h["path"], "line": h["line"]} for h in hits if h["path"] in scanned
                 or not h["path"].endswith(".py")]
    merged = ground(dedupe(findings), payload.get("language", "python"))
    metric("candidate_findings", len(merged))
    return {"findings": merged, "notes": {"tools": static["tools"], "llm_files": llm_files,
                                          "injection_attempts": injection, "tool_calls": budget.calls}}


def scan_diff(payload: dict) -> dict:
    """Skill scan_diff: scan changed files (plus affected neighbours) of a PR."""
    changed = set(payload.get("changed_files", []))
    files = [f for f in payload.get("files", []) if f["path"] in changed or f["path"] in payload.get("neighbours", [])]
    include_deps = any(p.endswith("requirements.txt") or "requirements" in p for p in changed)
    res = scan_files({**payload, "files": files, "include_repo_checks": include_deps})
    if not include_deps:  # secret scan for changed non-Python files
        sec = MCPToolClient("analysis").call("run_secret_scan", repo=payload["handle"],
                                             files=[p for p in changed if not p.endswith(".py")] or ["__none__"])
        res["findings"] = dedupe(res["findings"] + sec["findings"])
    keep = changed | set(payload.get("neighbours", []))
    res["findings"] = [f for f in res["findings"] if f["file_path"] in keep]
    return res


SPEC = AgentSpec(
    name="scanner-agent",
    description="Finds vulnerabilities, bugs, code smells and errors by combining static analysis with LLM reasoning.",
    skills=[Skill("scan_files", "Scan files", "Scan a set of repository files and return candidate findings.",
                  scan_files, ["security", "sast"]),
            Skill("scan_diff", "Scan PR diff", "Scan the changed files of a pull request.", scan_diff, ["pr"])],
)
