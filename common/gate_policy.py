"""PR gate decision policy (spec 4.4). Deterministic, auditable code: the LLM supplies
findings, this function makes the decision. Nothing in a finding's text can change it."""
from __future__ import annotations

from dataclasses import dataclass, field

from .models import Category, Finding, Severity

BLOCKING_CATEGORIES = {Category.VULNERABILITY, Category.BUG, Category.ERROR}
BLOCKING_SEVERITIES = {Severity.CRITICAL, Severity.MAJOR}


@dataclass
class GateDecision:
    decision: str  # BLOCK | APPROVE
    conclusion: str  # GitHub check conclusion: success | failure
    review_event: str  # APPROVE | REQUEST_CHANGES
    reason: str
    blocking: list[Finding] = field(default_factory=list)
    warnings: list[Finding] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict:
        return {
            "decision": self.decision, "conclusion": self.conclusion, "review_event": self.review_event,
            "reason": self.reason, "counts": self.counts,
            "blocking": [f.model_dump(mode="json") for f in self.blocking],
            "warnings": [f.model_dump(mode="json") for f in self.warnings],
        }


def is_blocking(f: Finding) -> bool:
    return f.category in BLOCKING_CATEGORIES and f.severity in BLOCKING_SEVERITIES


def decide(findings: list[Finding], *, scan_ok: bool = True, report_ok: bool = True,
           error: str = "") -> GateDecision:
    counts = {s.value: sum(1 for f in findings if f.severity == s) for s in Severity}
    if not scan_ok or not report_ok:
        reason = error or ("scan failed or timed out" if not scan_ok else "report validation failed")
        return GateDecision("BLOCK", "failure", "REQUEST_CHANGES",
                            f"Fail closed: {reason}. A human re-run is required.", counts=counts)
    blocking = [f for f in findings if is_blocking(f)]
    warnings = [f for f in findings if not is_blocking(f)]
    if blocking:
        return GateDecision("BLOCK", "failure", "REQUEST_CHANGES",
                            f"{len(blocking)} blocking finding(s) (critical/major vulnerability, bug or error).",
                            blocking, warnings, counts)
    if warnings:
        return GateDecision("APPROVE", "success", "APPROVE",
                            f"No blocking findings; {len(warnings)} warning(s) to review.", [], warnings, counts)
    return GateDecision("APPROVE", "success", "APPROVE", "No findings.", counts=counts)
