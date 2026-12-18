import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
SEEDED = ROOT / "evaluation" / "seeded_repo"


def _reset_caches() -> None:
    from common import config, llm, memory, storage
    from services.orchestrator import graph

    config.reset_settings()
    memory.get_memory.cache_clear()
    storage.get_storage.cache_clear()
    llm.get_chat_model.cache_clear()
    graph.get_app.cache_clear()
    graph.get_checkpointer.cache_clear()


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Every test gets its own workspace, data dir, offline mode and GitHub dry-run."""
    monkeypatch.setenv("CG_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("CG_WORKSPACE", str(tmp_path / "work"))
    monkeypatch.setenv("CG_USE_LLM", "false")
    monkeypatch.setenv("GITHUB_DRY_RUN", "true")
    monkeypatch.setenv("DEP_AUDIT_MODE", "snapshot")  # live advisory data changes over time
    for k in ["AOAI_ENDPOINT", "SEARCH_ENDPOINT", "COSMOS_ENDPOINT", "BLOB_ACCOUNT_URL", "FOUNDRY_PROJECT_ENDPOINT",
              "A2A_SHARED_SECRET", "ORCHESTRATOR_API_KEY", "WEBHOOK_SECRET", "CG_FAULT_INJECT",
              "REPO_MCP_URL", "ANALYSIS_MCP_URL", "GITHUB_MCP_URL", "SCANNER_A2A_URL", "VALIDATOR_A2A_URL",
              "REPORT_A2A_URL", "REPORT_VALIDATOR_A2A_URL", "PRGATE_A2A_URL"]:
        monkeypatch.delenv(k, raising=False)
    _reset_caches()
    yield tmp_path
    _reset_caches()


@pytest.fixture
def seeded_handle(isolated_env):
    from mcp_servers.repo_mcp import server as repo

    repo.clone_repo(str(SEEDED), scan_id="seeded")
    return "seeded"


@pytest.fixture
def repo_copy(tmp_path):
    dst = tmp_path / "repo_copy"
    shutil.copytree(SEEDED, dst)
    return dst


def sample_finding(**over) -> dict:
    base = {"id": "CG-0001", "category": "vulnerability", "severity": "critical",
            "title": "SQL injection", "file_path": "app/db/users.py", "start_line": 16, "end_line": 16,
            "evidence": "cur.execute(\"SELECT id, name, email FROM users WHERE name = '%s'\" % name)",
            "explanation": "User input is formatted into SQL.", "rule_id": "cg:py-sqli", "cwe": "CWE-89",
            "owasp": "A03:2021 Injection", "suggested_fix": "Use bound parameters.", "tool": "builtin+bandit"}
    base.update(over)
    return base


os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
