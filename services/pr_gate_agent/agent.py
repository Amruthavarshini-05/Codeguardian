"""PR Gate Agent (spec 4.1, 4.4, Phase 10).

decide_pr      -> applies the deterministic gate policy (common.gate_policy) to validated findings.
publish_result -> posts the GitHub check run (with line annotations), the review
                  (APPROVE / REQUEST_CHANGES) and a summary comment through github-mcp.
An alternative implementation on Microsoft Agent Framework lives in maf_track/pr_gate_maf.py.
"""
from __future__ import annotations

from common.a2a import AgentSpec, Skill
from common.gate_policy import decide
from common.mcp_runtime import MCPToolClient
from common.models import Finding

CHECK_NAME = "CodeGuardian AI"


def decide_pr(payload: dict) -> dict:
    findings = [Finding(**f) for f in payload.get("findings", [])]
    d = decide(findings, scan_ok=payload.get("scan_ok", True), report_ok=payload.get("report_ok", True),
               error=payload.get("error", ""))
    return d.as_dict()


def summary_markdown(decision: dict, report_url: str, override: dict | None = None) -> str:
    c = decision.get("counts", {})
    icon = "✅" if decision["decision"] == "APPROVE" else "⛔"
    lines = [f"## {icon} CodeGuardian AI: {decision['decision']}", "", decision["reason"], "",
             "| Critical | Major | Minor | Info |", "|---:|---:|---:|---:|",
             f"| {c.get('critical', 0)} | {c.get('major', 0)} | {c.get('minor', 0)} | {c.get('info', 0)} |", ""]
    if override:
        lines += [f"**Human override** by `{override['reviewer']}` at {override['timestamp']}: {override['reason']}", ""]
    if decision.get("blocking"):
        lines += ["### Blocking findings"] + [
            f"- **{f['severity'].upper()}** {f['title']} — `{f['file_path']}:{f['start_line']}`"
            + (f" ({f['cwe']})" if f.get("cwe") else "") for f in decision["blocking"][:20]] + [""]
    if decision.get("warnings"):
        lines += [f"### Warnings ({len(decision['warnings'])})"] + [
            f"- {f['severity']} {f['title']} — `{f['file_path']}:{f['start_line']}`" for f in decision["warnings"][:15]] + [""]
    if report_url:
        lines.append(f"[Full report]({report_url})")
    return "\n".join(lines)


def annotations(decision: dict) -> list[dict]:
    out = []
    for level, items in (("failure", decision.get("blocking", [])), ("warning", decision.get("warnings", []))):
        for f in items:
            out.append({"path": f["file_path"], "start_line": f["start_line"], "end_line": f["end_line"],
                        "annotation_level": level, "title": f"{f['severity'].upper()}: {f['title']}"[:255],
                        "message": f"{f['explanation']}\n\nFix: {f['suggested_fix']}"[:64000]})
    return out[:50]


def publish_result(payload: dict) -> dict:
    """Skill publish_result: {repo_full_name, pr_number, head_sha, check_run_id, decision, report_url, override}."""
    gh = MCPToolClient("github")
    decision, override = payload["decision"], payload.get("override")
    repo, pr = payload["repo_full_name"], payload["pr_number"]
    approve = decision["decision"] == "APPROVE" or bool(override and override.get("approve"))
    conclusion = "success" if approve else "failure"
    title = ("Approved by human override" if override and override.get("approve") else
             f"{decision['decision']}: {decision['reason']}")
    body = summary_markdown(decision, payload.get("report_url", ""), override)
    check_id = payload.get("check_run_id")
    if not check_id:
        check_id = gh.call("create_check_run", repo_full_name=repo, head_sha=payload.get("head_sha", ""),
                           name=CHECK_NAME)["id"]
    gh.call("update_check_run", repo_full_name=repo, check_run_id=check_id, conclusion=conclusion, title=title,
            summary=body, annotations=annotations(decision), details_url=payload.get("report_url", ""))
    review = gh.call("submit_review", repo_full_name=repo, pr_number=pr,
                     event="APPROVE" if approve else "REQUEST_CHANGES", body=body, commit_id=payload.get("head_sha", ""))
    return {"check_run_id": check_id, "conclusion": conclusion, "review_id": review.get("id"),
            "review_event": "APPROVE" if approve else "REQUEST_CHANGES"}


SPEC = AgentSpec(
    name="pr-gate-agent",
    description="Applies the PR gate policy and posts check and review results to GitHub.",
    skills=[Skill("decide_pr", "Decide PR", "Approve or block a PR from validated findings.", decide_pr, ["gate"]),
            Skill("publish_result", "Publish result", "Post check run, annotations and review to GitHub.",
                  publish_result, ["github"])],
)
