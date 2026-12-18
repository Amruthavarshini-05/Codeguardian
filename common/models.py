"""Shared typed schema exchanged by every CodeGuardian agent (spec section 4.2).

All agents, MCP tools and reports speak this one structure so that results can be
validated, stored, compared and evaluated.
"""
from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field, field_validator


class Category(str, Enum):
    VULNERABILITY = "vulnerability"
    BUG = "bug"
    CODE_SMELL = "code_smell"
    ERROR = "error"


class Severity(str, Enum):
    CRITICAL = "critical"
    MAJOR = "major"
    MINOR = "minor"
    INFO = "info"


SEVERITY_RANK = {Severity.CRITICAL: 0, Severity.MAJOR: 1, Severity.MINOR: 2, Severity.INFO: 3}

CWE_RE = re.compile(r"^CWE-\d{1,4}$")
OWASP_RE = re.compile(r"^A\d{2}:20\d{2}( .+)?$")


class Finding(BaseModel):
    """One issue in the scanned code. Fields up to `validated` are exactly the spec schema."""

    id: str
    category: Category
    severity: Severity
    title: str
    file_path: str
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    evidence: str = Field(description="Exact code snippet from the repo")
    explanation: str
    rule_id: str | None = None  # e.g. Semgrep or Bandit rule
    cwe: str | None = None  # e.g. CWE-89
    owasp: str | None = None  # e.g. A03:2021 Injection
    suggested_fix: str
    confidence: float = 0.0  # set by Code Validation Agent
    validated: bool = False

    # ---- extensions used by memory, RAG grounding and reporting ----
    tool: str = "llm"  # which detector produced it: bandit, semgrep, builtin, llm ...
    references: list[str] = Field(default_factory=list)  # RAG citations / advisory ids
    fingerprint: str = ""
    change_status: Literal["new", "existing", "fixed", "unknown"] = "unknown"
    validation_note: str = ""

    @field_validator("end_line")
    @classmethod
    def _end_after_start(cls, v: int, info: Any) -> int:
        start = info.data.get("start_line")
        if start is not None and v < start:
            return start
        return v

    def compute_fingerprint(self) -> str:
        """Stable id: rule family + path + normalised snippet (spec Phase 7 step 2)."""
        family = self.cwe or self.rule_id or self.title
        snippet = re.sub(r"\s+", " ", self.evidence).strip()
        raw = f"{family}|{self.file_path}|{snippet}"
        self.fingerprint = hashlib.sha256(raw.encode()).hexdigest()[:20]
        return self.fingerprint


class FindingList(BaseModel):
    """Wrapper used for LLM structured output."""

    findings: list[Finding] = Field(default_factory=list)


class LLMFinding(BaseModel):
    """Smaller schema the LLM fills in; ids, tool and fingerprint are added in code."""

    category: Category
    severity: Severity
    title: str
    start_line: int
    end_line: int
    evidence: str = Field(description="Code copied verbatim from the numbered listing")
    explanation: str
    cwe: str | None = None
    owasp: str | None = None
    suggested_fix: str


class LLMFindingList(BaseModel):
    findings: list[LLMFinding] = Field(default_factory=list)


class ValidationVerdict(BaseModel):
    """Structured output of the Code Validation Agent per candidate finding."""

    is_real: bool
    reachable: bool = Field(description="Is user-controlled or external data involved?")
    mitigated: bool = Field(description="Is a mitigation already present?")
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    justification: str


class ReportJudgement(BaseModel):
    """LLM judgement part of report validation (mechanical checks are pure Python)."""

    explanations_consistent: bool
    fixes_appropriate: bool
    wording_clear: bool
    problems: list[str] = Field(default_factory=list)


class ScanRequest(BaseModel):
    repo: str = Field(description="Git URL, or a local path when CG_ALLOW_LOCAL_REPOS=true")
    ref: str = "main"
    mode: Literal["full", "pr"] = "full"
    pr_number: int | None = None
    repo_full_name: str | None = None  # owner/name, PR mode
    head_sha: str | None = None


class Feedback(BaseModel):
    repo: str
    fingerprint: str
    decision: Literal["false_positive", "accepted_risk", "fixed"]
    user: str
    reason: str = ""
    timestamp: str = Field(default_factory=lambda: utcnow())


class Override(BaseModel):
    reviewer: str
    reason: str = Field(min_length=5)
    approve: bool = True


def utcnow() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (SEVERITY_RANK[f.severity], f.file_path, f.start_line))
