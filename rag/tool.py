"""LangChain tool wrapper so agents can call the knowledge base (Phase 4 step 6)."""
from __future__ import annotations

from langchain_core.tools import tool

from .retrieve import format_passages, retrieve


@tool
def security_knowledge_search(query: str, language: str = "python", cwe: str | None = None) -> str:
    """Search OWASP, CWE, secure-coding guides and organisation standards.
    Returns numbered passages with their source for citation."""
    return format_passages(retrieve(query, language=language, cwe=cwe))
