"""Phase 11B: Microsoft Agent Framework (MAF) track.

Re-implements the PR pipeline as MAF workflows to compare with the LangGraph orchestrator:
  * sequential: prepare -> scan -> validate -> gate
  * concurrent: prepare -> [security scan || quality scan] -> merge (fan-in) -> validate -> gate
Executors call the same A2A agents and MCP tools as the LangGraph track, so results are
comparable. Verified against agent-framework-core 1.27 (WorkflowBuilder, @executor,
WorkflowContext.send_message / yield_output, add_fan_out_edges / add_fan_in_edges).

    python -m maf_track.workflows evaluation/seeded_repo app/db/users.py [--concurrent]
"""
from __future__ import annotations

import argparse
import asyncio
import json
import uuid

from agent_framework import WorkflowBuilder, WorkflowContext, executor

from common.a2a import call_agent
from common.logging import correlation_id
from common.mcp_runtime import MCPToolClient

SECURITY_TOOLS = {"bandit", "semgrep", "builtin", "gitleaks", "secret-regex", "pip-audit", "dependency-snapshot", "llm"}


@executor(id="prepare")
async def prepare(req: dict, ctx: WorkflowContext[dict]) -> None:
    scan_id = req.get("scan_id") or f"maf-{uuid.uuid4().hex[:8]}"
    correlation_id.set(scan_id)
    repo = MCPToolClient("repo")
    handle = (await asyncio.to_thread(repo.call, "clone_repo", repo=req["repo"], scan_id=scan_id))["handle"]
    inv = await asyncio.to_thread(repo.call, "file_inventory", repo=handle)
    changed = set(req.get("changed_files", []))
    files = [f for f in inv["files"] if not changed or f["path"] in changed]
    await ctx.send_message({**req, "scan_id": scan_id, "handle": handle, "files": files})


async def _scan(state: dict) -> dict:
    payload = {"scan_id": state["scan_id"], "handle": state["handle"], "files": state["files"],
               "changed_files": [f["path"] for f in state["files"]], "include_repo_checks": False}
    return await asyncio.to_thread(call_agent, "scanner-agent", "scan_diff", payload)


@executor(id="scan")
async def scan_all(state: dict, ctx: WorkflowContext[dict]) -> None:
    res = await _scan(state)
    await ctx.send_message({**state, "findings": res["findings"]})


@executor(id="security_scan")
async def security_scan(state: dict, ctx: WorkflowContext[dict]) -> None:
    res = await _scan(state)
    sec = [f for f in res["findings"] if f["category"] != "code_smell"]
    await ctx.send_message({**state, "findings": sec, "branch": "security"})


@executor(id="quality_scan")
async def quality_scan(state: dict, ctx: WorkflowContext[dict]) -> None:
    res = await asyncio.to_thread(MCPToolClient("analysis").call, "run_linter", repo=state["handle"],
                                  files=[f["path"] for f in state["files"] if f["path"].endswith(".py")])
    await ctx.send_message({**state, "findings": res["findings"], "branch": "quality"})


@executor(id="merge")
async def merge(results: list[dict], ctx: WorkflowContext[dict]) -> None:
    base = dict(results[0])
    seen, merged = set(), []
    for r in results:
        for f in r["findings"]:
            key = (f["file_path"], f["start_line"], f.get("cwe") or f["title"])
            if key not in seen:
                seen.add(key)
                merged.append(f)
    base["findings"] = merged
    await ctx.send_message(base)


@executor(id="validate")
async def validate(state: dict, ctx: WorkflowContext[dict]) -> None:
    res = await asyncio.to_thread(call_agent, "validator-agent", "validate_findings",
                                  {"scan_id": state["scan_id"], "handle": state["handle"], "repo": state["repo"],
                                   "findings": state["findings"]})
    await ctx.send_message({**state, "validated": res["validated"]})


@executor(id="gate")
async def gate(state: dict, ctx: WorkflowContext[dict, dict]) -> None:
    decision = await asyncio.to_thread(call_agent, "pr-gate-agent", "decide_pr", {"findings": state["validated"]})
    await ctx.yield_output({"scan_id": state["scan_id"], "decision": decision["decision"],
                            "reason": decision["reason"], "counts": decision["counts"]})


def sequential_workflow():
    return (WorkflowBuilder(start_executor=prepare, name="codeguardian-sequential")
            .add_chain([prepare, scan_all, validate, gate]).build())


def concurrent_workflow():
    return (WorkflowBuilder(start_executor=prepare, name="codeguardian-concurrent")
            .add_fan_out_edges(prepare, [security_scan, quality_scan])
            .add_fan_in_edges([security_scan, quality_scan], merge)
            .add_edge(merge, validate).add_edge(validate, gate).build())


async def run(repo: str, changed: list[str], concurrent: bool) -> dict:
    wf = concurrent_workflow() if concurrent else sequential_workflow()
    result = await wf.run({"repo": repo, "changed_files": changed})
    outputs = result.get_outputs()
    return outputs[-1] if outputs else {"error": "no output"}


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("repo")
    ap.add_argument("changed", nargs="*")
    ap.add_argument("--concurrent", action="store_true")
    a = ap.parse_args()
    print(json.dumps(asyncio.run(run(a.repo, a.changed, a.concurrent)), indent=2))
