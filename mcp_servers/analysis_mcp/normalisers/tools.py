"""Normalisers for third-party analysers: Bandit, Semgrep, Ruff, pip-audit, Gitleaks.
Each takes the tool's raw JSON and returns Finding dicts. No LLM involvement."""
from __future__ import annotations

import re
from pathlib import Path

from common.models import Category as C
from common.models import Severity as S

from .base import make, rel_path

V, B, SM, E = C.VULNERABILITY, C.BUG, C.CODE_SMELL, C.ERROR

# Bandit test id -> (category, severity, cwe, title)
BANDIT_MAP = {
    "B102": (V, S.CRITICAL, "CWE-95", "Use of exec on dynamic input"),
    "B307": (V, S.CRITICAL, "CWE-95", "Use of eval on dynamic input"),
    "B601": (V, S.CRITICAL, "CWE-78", "Shell injection via paramiko"),
    "B602": (V, S.CRITICAL, "CWE-78", "Command injection: subprocess with shell=True"),
    "B604": (V, S.CRITICAL, "CWE-78", "Command injection: call with shell=True"),
    "B605": (V, S.CRITICAL, "CWE-78", "Command injection: process started with a shell"),
    "B608": (V, S.CRITICAL, "CWE-89", "SQL injection: query built from strings"),
    "B105": (V, S.CRITICAL, "CWE-798", "Hard-coded password"),
    "B106": (V, S.CRITICAL, "CWE-798", "Hard-coded password argument"),
    "B107": (V, S.CRITICAL, "CWE-798", "Hard-coded password default"),
    "B301": (V, S.MAJOR, "CWE-502", "Insecure deserialisation with pickle"),
    "B302": (V, S.MAJOR, "CWE-502", "Insecure deserialisation with marshal"),
    "B506": (V, S.MAJOR, "CWE-502", "Unsafe yaml.load"),
    "B303": (V, S.MAJOR, "CWE-327", "Weak hash algorithm (MD5/SHA1)"),
    "B324": (V, S.MAJOR, "CWE-327", "Weak hash algorithm (MD5/SHA1)"),
    "B501": (V, S.MAJOR, "CWE-295", "TLS certificate verification disabled"),
    "B201": (V, S.MAJOR, "CWE-489", "Flask debug mode enabled"),
    "B104": (V, S.MINOR, "CWE-605", "Binding to all interfaces"),
    "B311": (V, S.MINOR, "CWE-330", "Non-cryptographic random generator"),
    "B110": (SM, S.MINOR, "CWE-390", "Exception swallowed (try/except/pass)"),
    "B112": (SM, S.MINOR, "CWE-390", "Exception swallowed (try/except/continue)"),
}
# Bandit checks that only flag an import or a fixed-argv call. They are kept (the
# normaliser does not filter) but marked informational; the Code Validation Agent rejects
# them unless user-controlled data reaches the call.
BANDIT_INFO = {"B101", "B403", "B404", "B603", "B607", "B405", "B406", "B408", "B410", "B413"}


def normalise_bandit(base: Path, raw: dict) -> list[dict]:
    out = []
    for r in raw.get("results", []):
        tid = r.get("test_id", "")
        rel = rel_path(base, r["filename"])
        lines = r.get("line_range") or [r["line_number"]]
        if tid in BANDIT_MAP:
            cat, sev, cwe, title = BANDIT_MAP[tid]
        elif tid in BANDIT_INFO:
            cat, sev, cwe, title = V, S.INFO, f"CWE-{r.get('issue_cwe', {}).get('id', 0)}", r["test_name"]
        else:
            sev = {"HIGH": S.MAJOR, "MEDIUM": S.MAJOR, "LOW": S.MINOR}.get(r.get("issue_severity"), S.MINOR)
            cid = r.get("issue_cwe", {}).get("id")
            cat, cwe, title = V, f"CWE-{cid}" if cid else None, r.get("test_name", tid)
        out.append(make(base, tool="bandit", rule_id=f"bandit:{tid}", rel=rel, start=lines[0],
                        end=lines[-1], category=cat, severity=sev, title=title,
                        explanation=r.get("issue_text", ""), cwe=cwe if cwe != "CWE-0" else None))
    return out


SEMGREP_SEV = {"ERROR": S.CRITICAL, "WARNING": S.MAJOR, "INFO": S.MINOR}


def normalise_semgrep(base: Path, raw: dict) -> list[dict]:
    out = []
    for r in raw.get("results", []):
        meta = r.get("extra", {}).get("metadata", {})
        cwes = meta.get("cwe") or []
        cwe = (cwes[0] if isinstance(cwes, list) and cwes else str(cwes or "")).split(":")[0] or None
        cat = {"bug": B, "smell": SM, "error": E}.get(meta.get("category", ""), V)
        out.append(make(base, tool="semgrep", rule_id=f"semgrep:{r['check_id'].rsplit('.', 1)[-1]}",
                        rel=rel_path(base, r["path"]), start=r["start"]["line"], end=r["end"]["line"],
                        category=cat, severity=SEMGREP_SEV.get(r["extra"].get("severity"), S.MINOR),
                        title=meta.get("title", r["check_id"].rsplit(".", 1)[-1].replace("-", " ")),
                        explanation=r["extra"].get("message", ""), cwe=cwe))
    return out


RUFF_MAP = {
    "F401": (SM, S.INFO, "CWE-1164", "Unused import"),
    "F841": (SM, S.INFO, "CWE-563", "Unused variable"),
    "F821": (E, S.MAJOR, None, "Undefined name"),
    "E722": (SM, S.MINOR, "CWE-396", "Bare except"),
    "B006": (B, S.MINOR, None, "Mutable default argument"),
    "C901": (SM, S.INFO, "CWE-1121", "High cyclomatic complexity"),
    "PLR0913": (SM, S.INFO, "CWE-1064", "Too many parameters"),
    "PLR0915": (SM, S.INFO, None, "Long function"),
    "N802": (SM, S.INFO, None, "Poor naming: function name not snake_case"),
}


def normalise_ruff(base: Path, raw: list) -> list[dict]:
    out = []
    for r in raw:
        code = r.get("code") or "E999"
        cat, sev, cwe, title = RUFF_MAP.get(code, (E, S.MAJOR, None, "Syntax error") if code.startswith("E9")
                                           else (SM, S.INFO, None, r.get("message", code)))
        out.append(make(base, tool="ruff", rule_id=f"ruff:{code}", rel=rel_path(base, r["filename"]),
                        start=r["location"]["row"], end=r["location"]["row"], category=cat, severity=sev,
                        title=title, explanation=r.get("message", ""), cwe=cwe))
    return out


def normalise_pip_audit(base: Path, raw: dict, req_file: str) -> list[dict]:
    """One finding per vulnerable package (all advisory ids listed), so a package with several
    advisories does not produce duplicate findings on the same line."""
    out = []
    lines = (base / req_file).read_text(errors="ignore").splitlines()
    for dep in raw.get("dependencies", []):
        vulns = dep.get("vulns") or []
        if not vulns:
            continue
        line = next((i for i, ln in enumerate(lines, 1) if ln.lower().startswith(dep["name"].lower())), 1)
        ids = sorted({x for v in vulns for x in [v["id"], *v.get("aliases", [])]})
        fixes = sorted({fv for v in vulns for fv in v.get("fix_versions", [])},
                       key=lambda ver: tuple(int(n) for n in re.findall(r"\d+", ver)))
        fixed = fixes[-1] if fixes else "a version without known advisories"
        out.append(make(base, tool="pip-audit", rule_id=f"pip-audit:{vulns[0]['id']}", rel=req_file, start=line,
                        end=line, category=V, severity=S.MAJOR,
                        title=f"Vulnerable dependency {dep['name']} {dep['version']}",
                        explanation=f"{dep['name']} {dep['version']} is affected by {len(vulns)} advisory(ies): "
                                    f"{', '.join(ids)}. {(vulns[0].get('description') or '')[:250]}",
                        cwe="CWE-1395", references=ids,
                        fix=f"Upgrade {dep['name']} to {fixed} or later and pin the version."))
    return out


def normalise_gitleaks(base: Path, raw: list) -> list[dict]:
    out = []
    for r in raw:
        rel = rel_path(base, r["File"])
        out.append(make(base, tool="gitleaks", rule_id=f"gitleaks:{r['RuleID']}", rel=rel,
                        start=r["StartLine"], end=r.get("EndLine", r["StartLine"]), category=V,
                        severity=S.CRITICAL, title=f"Hard-coded secret ({r.get('Description', r['RuleID'])})",
                        explanation="A credential is committed to source control; anyone with read access "
                                    "to the repository can use it.", cwe="CWE-798"))
    return out
