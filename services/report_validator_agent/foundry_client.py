"""Calls the Report Validation Agent hosted in Foundry Agent Service (Phase 11A).

The agent (created by infra/foundry/create_report_validator.py) holds the checklist as
instructions. We send the compact report plus the mechanical check results and ask for a JSON
verdict. Verified against azure-ai-agents 1.1 (threads / messages / runs operations).
"""
from __future__ import annotations

import json
import re

from common.config import get_settings


def foundry_available() -> bool:
    s = get_settings()
    return bool(s.foundry_project_endpoint and s.foundry_agent_id)


def compact(report: dict) -> dict:
    return {"executive_summary": report["executive_summary"],
            "findings": [{k: f.get(k) for k in ("id", "title", "category", "severity", "file_path", "start_line",
                                                "end_line", "evidence", "explanation", "suggested_fix", "cwe", "owasp")}
                         for f in report["findings"][:80]]}


def judge_with_foundry(report: dict, mechanical: list[dict]) -> dict:  # pragma: no cover - needs Azure
    from azure.ai.agents import AgentsClient
    from azure.ai.agents.models import MessageRole
    from azure.identity import DefaultAzureCredential

    s = get_settings()
    client = AgentsClient(endpoint=s.foundry_project_endpoint, credential=DefaultAzureCredential())
    thread = client.threads.create()
    prompt = ("Validate this CodeGuardian report. Mechanical check results are authoritative and included. "
              "Judge whether explanations match the evidence, fixes are appropriate and wording is clear. "
              'Reply with JSON only: {"status": "approved"|"defects", "problems": [string]}\n\n'
              f"MECHANICAL_CHECKS={json.dumps(mechanical)}\nREPORT={json.dumps(compact(report))}")
    client.messages.create(thread_id=thread.id, role="user", content=prompt)
    run = client.runs.create_and_process(thread_id=thread.id, agent_id=s.foundry_agent_id)
    if run.status != "completed":
        raise RuntimeError(f"foundry run {run.status}: {getattr(run, 'last_error', '')}")
    msg = client.messages.get_last_message_text_by_role(thread_id=thread.id, role=MessageRole.AGENT)
    text = msg.text.value if msg else "{}"
    m = re.search(r"\{.*\}", text, re.S)
    return json.loads(m.group(0)) if m else {"status": "defects", "problems": ["unparseable Foundry reply"]}
