"""Mechanical report checks (Phase 6B step 2) - plain Python, no LLM.

Checklist: required fields present; paths exist; line numbers within file length; evidence
exists at the lines; summary counts equal detail counts; no duplicates; CWE/OWASP ids well
formed; no CVE ids that did not come from a dependency tool; secrets masked.
"""
from __future__ import annotations

import re
from collections import Counter

from common.mcp_runtime import MCPToolClient
from common.models import CWE_RE, OWASP_RE, Category, Severity

REQUIRED = ["id", "file_path", "start_line", "end_line", "evidence", "severity", "category", "explanation",
            "suggested_fix"]
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}")
DEP_TOOLS = ("pip-audit", "dependency-snapshot", "trivy")
CHECKLIST = ["required_fields", "paths_exist", "line_ranges", "evidence_matches", "summary_counts", "no_duplicates",
             "reference_format", "no_hallucinated_cves", "secrets_masked"]


def _norm(t: str) -> str:
    return re.sub(r"\s+", " ", t).strip()


def run_checks(report: dict, handle: str, repo: MCPToolClient | None = None) -> tuple[list[dict], list[dict]]:
    """Returns (checks, defects). A defect names the check and, where relevant, the finding id."""
    repo = repo or MCPToolClient("repo")
    defects: list[dict] = []
    findings = report.get("findings", [])

    def fail(check: str, detail: str, fid: str | None = None) -> None:
        defects.append({"check": check, "finding_id": fid, "detail": detail})

    file_cache: dict[str, dict] = {}
    for f in findings:
        fid = f.get("id")
        missing = [k for k in REQUIRED if f.get(k) in (None, "")]
        if missing:
            fail("required_fields", f"missing {', '.join(missing)}", fid)
            continue
        path = f["file_path"]
        if path not in file_cache:
            file_cache[path] = repo.call("get_file_hash", repo=handle, path=path)
        meta = file_cache[path]
        if not meta.get("exists"):
            fail("paths_exist", f"{path} does not exist in the repository", fid)
            continue
        if not (1 <= f["start_line"] <= f["end_line"] <= meta["lines"]):
            fail("line_ranges", f"lines {f['start_line']}-{f['end_line']} outside 1-{meta['lines']}", fid)
            continue
        lines = repo.call("read_lines", repo=handle, path=path, start=max(1, f["start_line"] - 3),
                          end=f["end_line"] + 3)["lines"]
        actual = _norm("\n".join(lines))
        ev = f["evidence"]
        if "****" in ev:  # masked secret: compare the unmasked prefix of each line
            ok = all(_norm(part.split("****")[0]) in actual for part in ev.splitlines() if part.strip())
        else:
            ok = _norm(ev) in actual
        if not ok:
            fail("evidence_matches", "evidence not found at the reported lines", fid)
        if f.get("cwe") and not CWE_RE.match(f["cwe"]):
            fail("reference_format", f"malformed CWE id {f['cwe']}", fid)
        if f.get("owasp") and not OWASP_RE.match(f["owasp"]):
            fail("reference_format", f"malformed OWASP id {f['owasp']}", fid)
        text = f"{f['explanation']} {f['suggested_fix']}"
        cves = set(CVE_RE.findall(text))
        refs = set(f.get("references", []))
        if cves and (not cves <= refs or not any(t in f.get("tool", "") for t in DEP_TOOLS)):
            fail("no_hallucinated_cves", f"CVE id(s) {sorted(cves - refs) or sorted(cves)} not backed by a "
                                         "dependency advisory", fid)
        if f.get("cwe") == "CWE-798" and "****" not in ev:
            fail("secrets_masked", "secret value is not masked in the evidence", fid)

    ids = Counter(f.get("id") for f in findings)
    fps = Counter(f.get("fingerprint") for f in findings if f.get("fingerprint"))
    for fid, n in ids.items():
        if n > 1:
            fail("no_duplicates", f"id {fid} used {n} times", fid)
    for fp, n in fps.items():
        if n > 1:
            dup = [f["id"] for f in findings if f.get("fingerprint") == fp][1:]
            for d in dup:
                fail("no_duplicates", f"duplicate of fingerprint {fp}", d)

    counts = report.get("executive_summary", {}).get("counts", {})
    exp_sev = {s.value: sum(1 for f in findings if f.get("severity") == s.value) for s in Severity}
    exp_cat = {c.value: sum(1 for f in findings if f.get("category") == c.value) for c in Category}
    if counts.get("by_severity") != exp_sev or counts.get("by_category") != exp_cat \
            or counts.get("total") != len(findings):
        fail("summary_counts", f"summary {counts.get('by_severity')} != details {exp_sev}")

    failed = {d["check"] for d in defects}
    checks = [{"name": c, "passed": c not in failed,
               "detail": "; ".join(d["detail"] for d in defects if d["check"] == c)[:300] or "ok"} for c in CHECKLIST]
    return checks, defects
