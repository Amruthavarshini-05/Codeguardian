"""Configuration loader (Appendix B keys). Values come from env vars, which in Azure
are populated from Key Vault secret references; a local .env is read for development.
Nothing secret is ever hard-coded here."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:  # pragma: no cover
    pass

ROOT = Path(__file__).resolve().parent.parent


def _env(key: str, default: str = "") -> str:
    return os.environ.get(key, default).strip()


def _int(key: str, default: int) -> int:
    try:
        return int(_env(key, str(default)))
    except ValueError:
        return default


def _bool(key: str, default: bool = False) -> bool:
    return _env(key, str(default)).lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    # Azure OpenAI
    aoai_endpoint: str = field(default_factory=lambda: _env("AOAI_ENDPOINT"))
    aoai_api_version: str = field(default_factory=lambda: _env("AOAI_API_VERSION", "2024-10-21"))
    aoai_api_key: str = field(default_factory=lambda: _env("AOAI_API_KEY"))  # only if RBAC is unavailable
    chat_deployment: str = field(default_factory=lambda: _env("CHAT_DEPLOYMENT", "chat"))
    embed_deployment: str = field(default_factory=lambda: _env("EMBED_DEPLOYMENT", "embed"))
    # Azure AI Search
    search_endpoint: str = field(default_factory=lambda: _env("SEARCH_ENDPOINT"))
    search_api_key: str = field(default_factory=lambda: _env("SEARCH_API_KEY"))
    search_index: str = field(default_factory=lambda: _env("SEARCH_INDEX", "cg-knowledge"))
    memory_index: str = field(default_factory=lambda: _env("SEARCH_MEMORY_INDEX", "cg-findings-memory"))
    # Cosmos DB / Blob / Key Vault
    cosmos_endpoint: str = field(default_factory=lambda: _env("COSMOS_ENDPOINT"))
    cosmos_key: str = field(default_factory=lambda: _env("COSMOS_KEY"))
    cosmos_db: str = field(default_factory=lambda: _env("COSMOS_DB", "codeguardian"))
    blob_account_url: str = field(default_factory=lambda: _env("BLOB_ACCOUNT_URL"))
    blob_connection_string: str = field(default_factory=lambda: _env("BLOB_CONNECTION_STRING"))
    report_container: str = field(default_factory=lambda: _env("REPORT_CONTAINER", "reports"))
    keyvault_url: str = field(default_factory=lambda: _env("KEYVAULT_URL"))
    # GitHub
    webhook_secret: str = field(default_factory=lambda: _env("WEBHOOK_SECRET"))
    github_app_id: str = field(default_factory=lambda: _env("GITHUB_APP_ID"))
    github_private_key: str = field(default_factory=lambda: _env("GITHUB_PRIVATE_KEY"))
    github_installation_id: str = field(default_factory=lambda: _env("GITHUB_INSTALLATION_ID"))
    github_token: str = field(default_factory=lambda: _env("GITHUB_TOKEN"))  # testing only
    github_api: str = field(default_factory=lambda: _env("GITHUB_API_URL", "https://api.github.com"))
    github_dry_run: bool = field(default_factory=lambda: _bool("GITHUB_DRY_RUN", False))
    # MCP servers (empty = call in-process)
    repo_mcp_url: str = field(default_factory=lambda: _env("REPO_MCP_URL"))
    analysis_mcp_url: str = field(default_factory=lambda: _env("ANALYSIS_MCP_URL"))
    github_mcp_url: str = field(default_factory=lambda: _env("GITHUB_MCP_URL"))
    # A2A agents (empty = call in-process)
    scanner_a2a_url: str = field(default_factory=lambda: _env("SCANNER_A2A_URL"))
    validator_a2a_url: str = field(default_factory=lambda: _env("VALIDATOR_A2A_URL"))
    report_a2a_url: str = field(default_factory=lambda: _env("REPORT_A2A_URL"))
    report_validator_a2a_url: str = field(default_factory=lambda: _env("REPORT_VALIDATOR_A2A_URL"))
    prgate_a2a_url: str = field(default_factory=lambda: _env("PRGATE_A2A_URL"))
    a2a_shared_secret: str = field(default_factory=lambda: _env("A2A_SHARED_SECRET"))
    a2a_timeout: int = field(default_factory=lambda: _int("A2A_TIMEOUT_SECONDS", 300))
    # Foundry Agent Service
    foundry_project_endpoint: str = field(default_factory=lambda: _env("FOUNDRY_PROJECT_ENDPOINT"))
    foundry_agent_id: str = field(default_factory=lambda: _env("FOUNDRY_AGENT_ID"))
    # API security
    api_key: str = field(default_factory=lambda: _env("ORCHESTRATOR_API_KEY"))
    override_users: str = field(default_factory=lambda: _env("OVERRIDE_ALLOWED_USERS"))
    public_base_url: str = field(default_factory=lambda: _env("PUBLIC_BASE_URL", "http://localhost:8080"))
    # Limits (cost and safety)
    max_files: int = field(default_factory=lambda: _int("MAX_FILES", 400))
    max_llm_files: int = field(default_factory=lambda: _int("MAX_LLM_FILES", 15))
    max_tokens_per_file: int = field(default_factory=lambda: _int("MAX_TOKENS_PER_FILE", 6000))
    max_file_bytes: int = field(default_factory=lambda: _int("MAX_FILE_BYTES", 300_000))
    max_tool_calls: int = field(default_factory=lambda: _int("MAX_TOOL_CALLS", 60))
    scan_timeout: int = field(default_factory=lambda: _int("SCAN_TIMEOUT_SECONDS", 900))
    token_budget: int = field(default_factory=lambda: _int("TOKEN_BUDGET_PER_SCAN", 250_000))
    max_report_retries: int = field(default_factory=lambda: _int("MAX_REPORT_RETRIES", 2))
    file_group_size: int = field(default_factory=lambda: _int("FILE_GROUP_SIZE", 25))
    rag_top_k: int = field(default_factory=lambda: _int("RAG_TOP_K", 5))
    # auto = pip-audit (live PyPI/OSV advisories) when installed, else snapshot;
    # snapshot = bundled advisories.json only (reproducible tests and evaluation)
    dep_audit_mode: str = field(default_factory=lambda: _env("DEP_AUDIT_MODE", "auto").lower())
    # Local runtime
    workspace: str = field(default_factory=lambda: _env("CG_WORKSPACE", str(ROOT / ".work")))
    data_dir: str = field(default_factory=lambda: _env("CG_DATA_DIR", str(ROOT / ".data")))
    allow_local_repos: bool = field(default_factory=lambda: _bool("CG_ALLOW_LOCAL_REPOS", True))
    use_llm: bool = field(default_factory=lambda: _bool("CG_USE_LLM", True))
    prompt_version: str = field(default_factory=lambda: _env("PROMPT_VERSION", "v2"))
    use_rag: bool = field(default_factory=lambda: _bool("CG_USE_RAG", True))
    deny_globs: str = field(
        default_factory=lambda: _env(
            "DENY_GLOBS", "*.pem,*.key,*.pfx,*.env,.env*,**/customer_data/**,**/*.sqlite"
        )
    )

    @property
    def llm_enabled(self) -> bool:
        return self.use_llm and bool(self.aoai_endpoint)


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()


def reset_settings() -> None:
    """Used by tests after changing env vars."""
    get_settings.cache_clear()
