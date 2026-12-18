"""Helpers shared by all normalisers: build a Finding with evidence read from disk."""
from __future__ import annotations

from pathlib import Path

from common.models import Category, Finding, Severity

OWASP = {
    "CWE-89": "A03:2021 Injection", "CWE-78": "A03:2021 Injection", "CWE-95": "A03:2021 Injection",
    "CWE-94": "A03:2021 Injection", "CWE-79": "A03:2021 Injection", "CWE-22": "A01:2021 Broken Access Control",
    "CWE-798": "A07:2021 Identification and Authentication Failures",
    "CWE-259": "A07:2021 Identification and Authentication Failures",
    "CWE-327": "A02:2021 Cryptographic Failures", "CWE-328": "A02:2021 Cryptographic Failures",
    "CWE-330": "A02:2021 Cryptographic Failures", "CWE-295": "A02:2021 Cryptographic Failures",
    "CWE-502": "A08:2021 Software and Data Integrity Failures",
    "CWE-1395": "A06:2021 Vulnerable and Outdated Components",
    "CWE-489": "A05:2021 Security Misconfiguration", "CWE-605": "A05:2021 Security Misconfiguration",
}

FIXES = {
    "CWE-89": "Use a parameterised query, e.g. cursor.execute(\"SELECT ... WHERE name = %s\", (name,)).",
    "CWE-78": "Avoid the shell: call subprocess.run([...], shell=False) with an argument list and validate input against an allow-list.",
    "CWE-95": "Remove eval/exec on external input; use ast.literal_eval or an explicit parser.",
    "CWE-798": "Remove the secret from source, rotate it, and load it at runtime from Azure Key Vault or an environment variable.",
    "CWE-327": "Use a modern algorithm: hashlib.sha256 for integrity, and bcrypt/argon2/hashlib.scrypt for passwords.",
    "CWE-502": "Do not deserialise untrusted data with pickle/marshal; use JSON with schema validation, or yaml.safe_load.",
    "CWE-295": "Keep TLS verification on (verify=True or a CA bundle path).",
    "CWE-1395": "Upgrade the package to a fixed version and pin it.",
    "CWE-489": "Never enable debug mode in deployable code; drive it from configuration that defaults to off.",
    "CWE-476": "Check for None before dereferencing, or provide a default value.",
    "CWE-193": "Fix the loop/index bounds: iterate range(len(x)) or over the items directly.",
    "CWE-775": "Open files with a context manager (with open(...) as f:) so they are always closed.",
    "CWE-390": "Handle or log the exception, or let it propagate; do not silently pass.",
    "CWE-396": "Catch the specific exceptions you expect instead of a bare except.",
    "CWE-561": "Remove unreachable code after return/raise.",
    "CWE-1164": "Remove the unused import.",
    "CWE-1121": "Split the function into smaller functions to reduce cyclomatic complexity.",
    "CWE-1064": "Group related parameters into a dataclass or reduce the number of parameters.",
    "CWE-1124": "Reduce nesting with guard clauses and early returns.",
    "CWE-1041": "Extract the duplicated logic into a single shared function.",
    "CWE-1108": "Pass state explicitly instead of mutating module-level globals.",
}


def read_evidence(base: Path, rel: str, start: int, end: int, max_lines: int = 6) -> str:
    p = base / rel
    try:
        lines = p.read_text(errors="ignore").splitlines()
    except OSError:
        return ""
    end = min(end, start + max_lines - 1, len(lines))
    return "\n".join(lines[start - 1:end]).rstrip()


def make(base: Path, *, tool: str, rule_id: str, rel: str, start: int, end: int | None,
         category: Category, severity: Severity, title: str, explanation: str,
         cwe: str | None = None, fix: str | None = None, references: list[str] | None = None,
         evidence: str | None = None) -> dict:
    end = max(end or start, start)
    ev = evidence if evidence is not None else read_evidence(base, rel, start, end)
    f = Finding(
        id="tmp", category=category, severity=severity, title=title, file_path=rel,
        start_line=start, end_line=end, evidence=ev, explanation=explanation, rule_id=rule_id,
        cwe=cwe, owasp=OWASP.get(cwe or ""), tool=tool,
        suggested_fix=fix or FIXES.get(cwe or "", "Review and correct the code."),
        references=references or [],
    )
    f.compute_fingerprint()
    return f.model_dump(mode="json")


def rel_path(base: Path, filename: str) -> str:
    p = Path(filename)
    try:
        return (p if not p.is_absolute() else p.resolve().relative_to(base.resolve())).as_posix().removeprefix("./")
    except ValueError:
        return p.as_posix()
