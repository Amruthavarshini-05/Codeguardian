"""Azure OpenAI access through LangChain, secretless (managed identity / Entra ID).

If AOAI_ENDPOINT is not configured (or CG_USE_LLM=false) `get_chat_model()` returns None
and every agent falls back to its deterministic path. That keeps the project runnable
offline for development, CI and demos, and is also the fail-safe if the model is down.
"""
from __future__ import annotations

import threading
from functools import lru_cache
from typing import Any

from .config import get_settings
from .logging import get_logger, log_event
from .telemetry import metric

log = get_logger("llm")


class TokenBudget:
    """Per-scan token accounting so a scan cannot run away on cost (Phase 13 step 6)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.used: dict[str, int] = {}

    def add(self, scan_id: str, tokens: int) -> None:
        with self._lock:
            self.used[scan_id] = self.used.get(scan_id, 0) + tokens

    def remaining(self, scan_id: str) -> int:
        return get_settings().token_budget - self.used.get(scan_id, 0)

    def exhausted(self, scan_id: str) -> bool:
        return self.remaining(scan_id) <= 0


budget = TokenBudget()


def _token_provider():
    from azure.identity import DefaultAzureCredential, get_bearer_token_provider

    return get_bearer_token_provider(
        DefaultAzureCredential(), "https://cognitiveservices.azure.com/.default"
    )


@lru_cache(maxsize=4)
def get_chat_model(temperature: float = 0.0) -> Any | None:
    s = get_settings()
    if not s.llm_enabled:
        return None
    try:
        from langchain_openai import AzureChatOpenAI

        auth = {"api_key": s.aoai_api_key} if s.aoai_api_key else {"azure_ad_token_provider": _token_provider()}
        return AzureChatOpenAI(
            azure_endpoint=s.aoai_endpoint,
            azure_deployment=s.chat_deployment,  # deployment name, not model name
            api_version=s.aoai_api_version,
            **auth,
            temperature=temperature,
            max_retries=4,  # exponential backoff on 429
            timeout=120,
        )
    except Exception as exc:  # pragma: no cover
        log_event(log, "chat model unavailable", error=str(exc))
        return None


@lru_cache(maxsize=1)
def get_embeddings() -> Any | None:
    s = get_settings()
    if not s.aoai_endpoint:
        return None
    from langchain_openai import AzureOpenAIEmbeddings

    auth = {"api_key": s.aoai_api_key} if s.aoai_api_key else {"azure_ad_token_provider": _token_provider()}
    return AzureOpenAIEmbeddings(
        azure_endpoint=s.aoai_endpoint,
        azure_deployment=s.embed_deployment,
        api_version=s.aoai_api_version,
        **auth,
    )


def invoke_structured(schema: type, messages: list, scan_id: str, agent: str) -> Any | None:
    """Call the chat model with structured output, recording token usage.

    Returns None when no model is configured or the scan's token budget is exhausted,
    so callers degrade to deterministic behaviour instead of failing.
    """
    llm = get_chat_model()
    if llm is None or budget.exhausted(scan_id):
        return None
    runnable = llm.with_structured_output(schema, include_raw=True)
    out = runnable.invoke(messages)
    raw = out.get("raw")
    usage = getattr(raw, "usage_metadata", None) or {}
    total = int(usage.get("total_tokens", 0))
    budget.add(scan_id, total)
    metric("llm_tokens", total, agent=agent)
    if out.get("parsing_error"):
        log_event(log, "structured output parse error", agent=agent, error=str(out["parsing_error"]))
        return None
    return out.get("parsed")
