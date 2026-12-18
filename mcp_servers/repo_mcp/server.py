"""repo-mcp: read-only repository access as MCP tools (spec 4.7, Phase 3).

Tools: clone_repo, list_files, file_inventory, read_file, read_lines, search_code, get_file_hash.
Every path is resolved inside the sandboxed workspace; path traversal is rejected.
Repository code is never executed (git hooks disabled, no submodules).
"""
from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import os
import re
import shutil
import subprocess  # nosec B404 - fixed argv, no shell
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from mcp.server.fastmcp import FastMCP

from common.config import get_settings

mcp = FastMCP("repo-mcp", host="0.0.0.0", stateless_http=True, json_response=True)

CODE_EXT = {".py": "python", ".js": "javascript", ".ts": "typescript", ".jsx": "javascript"}
TEXT_EXT = set(CODE_EXT) | {".txt", ".cfg", ".ini", ".toml", ".yaml", ".yml", ".json", ".md", ".env",
                            ".sh", ".html"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".tox"}
RISK_PATTERNS = {
    "auth": r"auth|login|password|session|token|jwt",
    "database": r"\bsql|cursor|execute|query|orm|db\b",
    "file_upload": r"upload|multipart|save\(|open\(",
    "crypto": r"hashlib|crypto|cipher|md5|sha1|random",
    "subprocess": r"subprocess|os\.system|popen|exec\(|eval\(",
    "deserialisation": r"pickle|yaml\.load|marshal|shelve",
    "network": r"requests\.|urllib|http|socket",
}


def _root() -> Path:
    root = Path(get_settings().workspace).resolve()
    root.mkdir(parents=True, exist_ok=True)
    return root


def _safe(path: str) -> Path:
    root = _root()
    p = (root / path).resolve()
    if root not in p.parents and p != root:
        raise ValueError("Path outside workspace")
    return p


def _denied(rel: str) -> bool:
    globs = [g.strip() for g in get_settings().deny_globs.split(",") if g.strip()]
    name = rel.rsplit("/", 1)[-1]
    return any(fnmatch.fnmatch(rel, g) or fnmatch.fnmatch(name, g) for g in globs)


def _git(args: list[str], cwd: Path | None = None) -> str:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    out = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args], cwd=cwd, env=env,  # nosec B603
                         capture_output=True, text=True, timeout=300)
    if out.returncode != 0:  # surface git's own message (token-free) instead of a bare exit code
        msg = re.sub(r"https://[^@\s]+@", "https://***@", (out.stderr or out.stdout).strip())[-500:]
        raise RuntimeError(f"git {args[0]} failed: {msg}")
    return out.stdout.strip()


def _copy_plain(src: Path, dest: Path) -> None:
    """Copy file contents only (no chmod/metadata, no .git): works on SMB/Azure Files shares."""
    for dirpath, dirnames, filenames in os.walk(src):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        target = dest / Path(dirpath).relative_to(src)
        target.mkdir(parents=True, exist_ok=True)
        for fn in filenames:
            s = Path(dirpath) / fn
            if s.is_symlink():
                continue  # never follow links out of the repository
            shutil.copyfile(s, target / fn)


@mcp.tool()
def clone_repo(repo: str, ref: str = "main", scan_id: str = "local") -> dict:
    """Clone a repository (https URL, or local path in dev mode) into the sandbox workspace.
    Returns the workspace handle to pass to the other tools."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,80}", scan_id):
        raise ValueError("invalid scan_id")
    dest = _safe(scan_id)
    if dest.exists():
        shutil.rmtree(dest)
    s = get_settings()
    local = Path(repo).expanduser()
    if s.allow_local_repos and local.is_dir():
        shutil.copytree(local, dest, ignore=shutil.ignore_patterns(*SKIP_DIRS - {".git"}), symlinks=False)
        commit = "local"
        if (dest / ".git").exists():
            with contextlib.suppress(Exception):  # a copied folder may not be a git checkout
                commit = _git(["rev-parse", "HEAD"], dest)
        return {"handle": scan_id, "commit": commit, "source": "local"}
    parsed = urlparse(repo)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError("only https repository URLs are allowed")
    url = repo
    if s.github_token and parsed.netloc == "github.com":  # read-only token for private repos
        url = repo.replace("https://", f"https://x-access-token:{s.github_token}@", 1)
    is_sha = re.fullmatch(r"[0-9a-f]{7,40}", ref or "") is not None
    # Clone on the container's local disk (git needs chmod/locks that network shares such as
    # Azure Files refuse), then copy plain files into the shared workspace for analysis-mcp.
    with tempfile.TemporaryDirectory(prefix="clone-") as tmp:
        local = Path(tmp) / "repo"
        if is_sha or (ref or "").startswith("refs/pull/"):
            _git(["init", "-q", str(local)])
            _git(["remote", "add", "origin", url], local)
            _git(["fetch", "--depth", "1", "-q", "origin", ref], local)
            _git(["checkout", "-q", "FETCH_HEAD"], local)
        else:
            _git(["clone", "--depth", "1", "--no-recurse-submodules", "-q", "--branch", ref, url, str(local)])
        commit = _git(["rev-parse", "HEAD"], local)
        _copy_plain(local, dest)
    return {"handle": scan_id, "commit": commit, "source": "git"}


def _iter_files(base: Path):
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            yield Path(dirpath) / fn


@mcp.tool()
def list_files(repo: str, pattern: str = "**/*.py") -> list[str]:
    """List files in a cloned repo matching a glob pattern (deny-listed files excluded)."""
    base = _safe(repo)
    out = []
    for f in _iter_files(base):
        rel = f.relative_to(base).as_posix()
        if (fnmatch.fnmatch(rel, pattern) or fnmatch.fnmatch(rel, pattern.removeprefix("**/"))) \
                and not _denied(rel):
            out.append(rel)
    return sorted(out)


@mcp.tool()
def file_inventory(repo: str) -> dict:
    """Inventory of text/code files with size, line count, language and risk tags."""
    base = _safe(repo)
    s = get_settings()
    files, skipped = [], []
    for f in _iter_files(base):
        rel = f.relative_to(base).as_posix()
        if f.suffix.lower() not in TEXT_EXT and f.name not in {"requirements.txt", "Dockerfile"}:
            continue
        if _denied(rel):
            skipped.append({"path": rel, "reason": "deny-list"})
            continue
        size = f.stat().st_size
        if size > s.max_file_bytes:
            skipped.append({"path": rel, "reason": f"larger than {s.max_file_bytes} bytes"})
            continue
        text = f.read_text(errors="ignore")
        tags = [t for t, pat in RISK_PATTERNS.items() if re.search(pat, text, re.I)]
        files.append({"path": rel, "bytes": size, "lines": text.count("\n") + 1,
                      "language": CODE_EXT.get(f.suffix.lower(), "text"), "risk_tags": tags})
    files.sort(key=lambda x: x["path"])
    if len(files) > s.max_files:
        skipped += [{"path": x["path"], "reason": "MAX_FILES limit"} for x in files[s.max_files:]]
        files = files[: s.max_files]
    return {"files": files, "skipped": skipped}


@mcp.tool()
def read_file(repo: str, path: str, start: int = 1, end: int = 200) -> str:
    """Read a line range from a file, prefixed with line numbers."""
    lines = _safe(f"{repo}/{path}").read_text(errors="ignore").splitlines()
    start = max(1, start)
    return "\n".join(f"{i}: {line}" for i, line in enumerate(lines[start - 1:end], start))


@mcp.tool()
def read_lines(repo: str, path: str, start: int = 1, end: int = 200) -> dict:
    """Raw lines for a range plus the file's total line count (used for evidence checks)."""
    p = _safe(f"{repo}/{path}")
    if not p.is_file():
        return {"exists": False, "lines": [], "total": 0}
    lines = p.read_text(errors="ignore").splitlines()
    return {"exists": True, "lines": lines[max(0, start - 1):end], "total": len(lines)}


@mcp.tool()
def search_code(repo: str, query: str, pattern: str = "**/*.py", max_results: int = 50) -> list[dict]:
    """Regex search across files; returns path, line and text for each match."""
    base = _safe(repo)
    rx = re.compile(query)
    hits: list[dict] = []
    for rel in list_files(repo, pattern):
        for i, line in enumerate((base / rel).read_text(errors="ignore").splitlines(), 1):
            if rx.search(line):
                hits.append({"path": rel, "line": i, "text": line.strip()[:200]})
                if len(hits) >= max_results:
                    return hits
    return hits


@mcp.tool()
def get_file_hash(repo: str, path: str) -> dict:
    """SHA-256, size and line count of a file; exists=false when the path is not in the repo."""
    p = _safe(f"{repo}/{path}")
    if not p.is_file():
        return {"exists": False}
    data = p.read_bytes()
    return {"exists": True, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data),
            "lines": data.decode(errors="ignore").count("\n") + (0 if data.endswith(b"\n") else 1)}


if __name__ == "__main__":
    from common.mcp_runtime import serve

    serve(mcp, "repo-mcp", int(os.environ.get("PORT", "8000")))
