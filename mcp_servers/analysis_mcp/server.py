"""analysis-mcp: static-analysis tools exposed as MCP tools (spec 4.7, Phase 3).

run_semgrep, run_bandit, run_dependency_audit, run_secret_scan, run_linter, run_builtin_rules
and run_all. Every tool returns normalised Finding JSON (no LLM involved). Analysers run as
subprocesses with fixed argv and timeouts; repository code is never executed.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess  # nosec B404 - fixed argv lists only
import tempfile
from pathlib import Path

from mcp.server.fastmcp import FastMCP

from common.config import get_settings
from common.models import Category, Severity
from mcp_servers.analysis_mcp.normalisers import python_rules, tools
from mcp_servers.analysis_mcp.normalisers.base import make

mcp = FastMCP("analysis-mcp", host="0.0.0.0", stateless_http=True, json_response=True)
HERE = Path(__file__).parent
TIMEOUT = 300


def _base(repo: str) -> Path:
    root = Path(get_settings().workspace).resolve()
    p = (root / repo).resolve()
    if root not in p.parents:
        raise ValueError("Path outside workspace")
    return p


def _files(base: Path, files: list[str] | None, suffix: str = ".py") -> list[str]:
    if files:
        out = []
        for f in files:
            p = (base / f).resolve()
            if base in p.parents and p.is_file() and f.endswith(suffix):
                out.append(f)
        return out
    skip = {".git", "node_modules", "__pycache__", ".venv", "venv"}
    return sorted(p.relative_to(base).as_posix() for p in base.rglob(f"*{suffix}")
                  if not skip & set(p.relative_to(base).parts))


def _run(argv: list[str], cwd: Path) -> subprocess.CompletedProcess:
    # Minimal environment (no secrets leak into analysers). Windows tools also need the system
    # variables below, otherwise Python-based analysers fail to start and return no output.
    keep = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP",
            "USERPROFILE", "APPDATA", "LOCALAPPDATA", "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
            "REQUESTS_CA_BUNDLE", "SSL_CERT_FILE")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env.update({"HOME": tempfile.gettempdir(), "SEMGREP_SEND_METRICS": "off", "PYTHONIOENCODING": "utf-8"})
    exe = shutil.which(argv[0]) or argv[0]  # resolve .exe/.cmd shims on Windows
    return subprocess.run([exe, *argv[1:]], cwd=cwd, capture_output=True, text=True, encoding="utf-8",
                          errors="replace", timeout=TIMEOUT, env=env)  # nosec B603


def _json(text: str | None, default):
    """Parse a tool's JSON output; tolerate empty or noisy output (returns the default)."""
    try:
        return json.loads(text) if text and text.strip() else default
    except json.JSONDecodeError:
        return default


def _status(name: str, ok: bool, detail: str = "") -> dict:
    return {"tool": name, "status": "ok" if ok else "skipped", "detail": detail}


@mcp.tool()
def run_bandit(repo: str, files: list[str] | None = None) -> dict:
    """Run Bandit on Python files; returns {findings, status}."""
    base = _base(repo)
    targets = _files(base, files)
    if not shutil.which("bandit"):
        return {"findings": [], "status": _status("bandit", False, "not installed")}
    if not targets:
        return {"findings": [], "status": _status("bandit", True, "no python files")}
    proc = _run(["bandit", "-q", "-f", "json", *targets], base)
    raw = _json(proc.stdout, {})
    return {"findings": tools.normalise_bandit(base, raw), "status": _status("bandit", True)}


@mcp.tool()
def run_semgrep(repo: str, files: list[str] | None = None) -> dict:
    """Run Semgrep with the bundled local rule set (no registry/network)."""
    base = _base(repo)
    targets = _files(base, files)
    if not shutil.which("semgrep"):
        return {"findings": [], "status": _status("semgrep", False, "not installed")}
    if not targets:
        return {"findings": [], "status": _status("semgrep", True, "no python files")}
    proc = _run(["semgrep", "--config", str(HERE / "semgrep_rules.yml"), "--json", "--metrics=off",
                 "--disable-version-check", "--quiet", *targets], base)
    raw = _json(proc.stdout, {})
    return {"findings": tools.normalise_semgrep(base, raw), "status": _status("semgrep", True)}


@mcp.tool()
def run_linter(repo: str, files: list[str] | None = None) -> dict:
    """Run Ruff with a focused rule set (bugs, errors and maintainability smells)."""
    base = _base(repo)
    targets = _files(base, files)
    if not shutil.which("ruff"):
        return {"findings": [], "status": _status("ruff", False, "not installed")}
    if not targets:
        return {"findings": [], "status": _status("ruff", True, "no python files")}
    proc = _run(["ruff", "check", "--no-cache", "--isolated", "--output-format", "json", "--exit-zero",
                 "--select", "F401,F841,F821,E722,E9,B006,C901,PLR0913,PLR0915,N802",
                 "--config", "lint.mccabe.max-complexity=10", "--config", "lint.pylint.max-args=6",
                 "--config", "lint.pylint.max-statements=50", *targets], base)
    raw = _json(proc.stdout, [])
    return {"findings": tools.normalise_ruff(base, raw), "status": _status("ruff", True)}


def _ver(v: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


@mcp.tool()
def run_dependency_audit(repo: str) -> dict:
    """Audit requirements*.txt with pip-audit; falls back to the bundled advisory snapshot."""
    base = _base(repo)
    reqs = [p.relative_to(base).as_posix() for p in base.rglob("requirements*.txt")
            if ".git" not in p.parts]
    findings: list[dict] = []
    use_pip_audit = get_settings().dep_audit_mode != "snapshot" and shutil.which("pip-audit") is not None
    for req in reqs:
        if use_pip_audit:
            proc = _run(["pip-audit", "-r", req, "-f", "json", "--progress-spinner", "off",
                         "--no-deps", "--disable-pip"], base)
            # exit 0 = clean, 1 = vulnerabilities found; anything else (or no JSON) means pip-audit
            # could not reach the advisory database (offline, proxy) -> use the snapshot below
            raw = _json(proc.stdout, {})
            if proc.returncode in (0, 1) and isinstance(raw, dict) and raw.get("dependencies"):
                findings += tools.normalise_pip_audit(base, raw, req)
                continue
            use_pip_audit = False
        adv = json.loads((HERE / "advisories.json").read_text())["advisories"]
        for i, line in enumerate((base / req).read_text(errors="ignore").splitlines(), 1):
            m = re.match(r"^\s*([A-Za-z0-9_.\-]+)\s*==\s*([0-9][^\s;#]*)", line)
            if not m:
                continue
            name, version = m.group(1).lower().replace("_", "-"), m.group(2)
            for a in adv:
                if a["package"] == name and _ver(version) < _ver(a["fixed"]):
                    findings.append(make(base, tool="dependency-snapshot", rule_id=f"deps:{a['id']}", rel=req,
                                         start=i, end=i, category=Category.VULNERABILITY, severity=Severity.MAJOR,
                                         title=f"Vulnerable dependency {m.group(1)} {version}",
                                         explanation=f"{m.group(1)} {version} is affected by {a['id']}: {a['summary']}",
                                         cwe="CWE-1395", references=[a["id"]],
                                         fix=f"Upgrade {m.group(1)} to {a['fixed']} or later and pin the version."))
    tool = "pip-audit" if use_pip_audit else "dependency-snapshot"
    return {"findings": findings, "status": _status(tool, True, f"{len(reqs)} requirement file(s)")}


@mcp.tool()
def run_secret_scan(repo: str, files: list[str] | None = None) -> dict:
    """Secret scan with Gitleaks (redacted output); regex fallback for non-Python files."""
    base = _base(repo)
    all_files = files or [p.relative_to(base).as_posix() for p in base.rglob("*")
                          if p.is_file() and ".git" not in p.parts]
    if shutil.which("gitleaks"):
        with tempfile.TemporaryDirectory() as td:
            report = Path(td) / "gl.json"
            _run(["gitleaks", "detect", "--no-git", "--redact", "--source", str(base), "--report-format",
                  "json", "--report-path", str(report), "--exit-code", "0"], base)
            raw = _json(report.read_text(), []) if report.exists() else []
        if files:
            raw = [r for r in raw if any(r["File"].endswith(f) for f in files)]
        return {"findings": tools.normalise_gitleaks(base, raw), "status": _status("gitleaks", True)}
    return {"findings": python_rules.regex_secret_scan(base, all_files),
            "status": _status("secret-regex", True, "gitleaks not installed; regex fallback")}


@mcp.tool()
def run_builtin_rules(repo: str, files: list[str] | None = None) -> dict:
    """CodeGuardian AST analyser for Python (data-flow-lite security, bugs and smells)."""
    base = _base(repo)
    findings: list[dict] = []
    for rel in _files(base, files):
        findings += python_rules.analyse_file(base, rel)
    return {"findings": findings, "status": _status("builtin", True)}


@mcp.tool()
def run_all(repo: str, files: list[str] | None = None, include_repo_checks: bool = True) -> dict:
    """Run every analyser. Repo-wide checks (dependencies, secrets in config files) run once."""
    results = [run_builtin_rules(repo, files), run_bandit(repo, files), run_semgrep(repo, files),
               run_linter(repo, files)]
    if include_repo_checks:
        results += [run_dependency_audit(repo), run_secret_scan(repo, None)]
    return {"findings": [f for r in results for f in r["findings"]], "tools": [r["status"] for r in results]}


if __name__ == "__main__":
    from common.mcp_runtime import serve

    serve(mcp, "analysis-mcp", int(os.environ.get("PORT", "8000")))
