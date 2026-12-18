"""CodeGuardian built-in Python analyser (AST based, deterministic).

Complements Bandit/Semgrep/Ruff with data-flow-lite checks they miss (SQL built in a
variable then executed, None dereference, off-by-one, resource leaks, duplicated code,
dead code, nesting) and guarantees a baseline when an external tool is unavailable.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

from common.models import Category as C
from common.models import Severity as S

from .base import make

SECRET_NAME = re.compile(r"(?i)(passw(or)?d|passwd|secret|api_?key|access_?key|auth_?token|private_?key|token)$")
SECRET_VALUE = [re.compile(r"AKIA[0-9A-Z]{16}"), re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}"),
                re.compile(r"sk-[A-Za-z0-9]{20,}"), re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")]
SQL_SINKS = {"execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query", "mogrify"}
SUBPROCESS = {"run", "call", "Popen", "check_output", "check_call", "getoutput", "getstatusoutput"}
NULLABLE_CALLS = {"get", "match", "search", "fullmatch", "find_one", "first", "getattr"}
BRANCHES = (ast.If, ast.For, ast.While, ast.Try, ast.With, ast.AsyncFor, ast.AsyncWith, ast.ExceptHandler,
            ast.BoolOp, ast.IfExp, ast.comprehension, ast.Assert, ast.match_case)
MAX_PARAMS, MAX_COMPLEXITY, MAX_FUNC_LINES, MAX_NESTING = 6, 10, 60, 4


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return f"{_name(node.value)}.{node.attr}"
    if isinstance(node, ast.Call):
        return _name(node.func)
    return ""


def _is_dynamic_string(node: ast.AST | None) -> bool:
    """String built from non-constant parts: f-string, %, +, or .format()."""
    if node is None:
        return False
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Mod):
        return isinstance(node.left, (ast.Constant, ast.JoinedStr)) and not isinstance(node.right, ast.Constant)
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        parts = [node.left, node.right]
        has_str = any(isinstance(p, ast.Constant) and isinstance(p.value, str) or _is_dynamic_string(p) for p in parts)
        has_var = any(not isinstance(p, ast.Constant) for p in parts)
        return has_str and has_var
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return isinstance(node.func.value, ast.Constant) and bool(node.args or node.keywords)
    return False


def _const(node: ast.AST | None) -> bool:
    return isinstance(node, ast.Constant) or (isinstance(node, (ast.List, ast.Tuple)) and
                                              all(isinstance(e, ast.Constant) for e in node.elts))


def _kw(call: ast.Call, name: str) -> ast.AST | None:
    return next((k.value for k in call.keywords if k.arg == name), None)


class _FuncInfo:
    def __init__(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self.node = node
        self.assigned: dict[str, ast.AST] = {}
        for n in ast.walk(node):
            if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name):
                self.assigned[n.targets[0].id] = n.value


class Analyzer(ast.NodeVisitor):
    def __init__(self, base: Path, rel: str, source: str) -> None:
        self.base, self.rel, self.src = base, rel, source
        self.lines = source.splitlines()
        self.out: list[dict] = []
        self.func_stack: list[_FuncInfo] = []
        self.seen: set[tuple] = set()

    # ------------------------------------------------------------------ helpers
    def add(self, node_or_line: ast.AST | int, cat: C, sev: S, title: str, expl: str, cwe: str | None,
            rule: str, end: int | None = None) -> None:
        start = node_or_line if isinstance(node_or_line, int) else node_or_line.lineno
        if end is None:
            end = start if isinstance(node_or_line, int) else (getattr(node_or_line, "end_lineno", start) or start)
        key = (rule, start)
        if key in self.seen:
            return
        self.seen.add(key)
        self.out.append(make(self.base, tool="builtin", rule_id=f"cg:{rule}", rel=self.rel, start=start,
                             end=min(end, start + 5), category=cat, severity=sev, title=title,
                             explanation=expl, cwe=cwe))

    def resolve(self, node: ast.AST) -> ast.AST:
        if isinstance(node, ast.Name) and self.func_stack:
            return self.func_stack[-1].assigned.get(node.id, node)
        return node

    # ------------------------------------------------------------------ visitors
    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        self.func_stack.append(_FuncInfo(node))
        self._function_smells(node)
        self._null_and_leaks(node)
        self.generic_visit(node)
        self.func_stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Call(self, node: ast.Call) -> None:
        fname = _name(node.func)
        attr = node.func.attr if isinstance(node.func, ast.Attribute) else fname
        arg0 = node.args[0] if node.args else None
        # --- SQL injection
        if attr in SQL_SINKS and arg0 is not None:
            src = self.resolve(arg0)
            if _is_dynamic_string(arg0) or _is_dynamic_string(src):
                start = min(getattr(src, "lineno", node.lineno), node.lineno)
                self.add(start, C.VULNERABILITY, S.CRITICAL, "SQL injection: query built from untrusted input",
                         "The SQL statement is assembled with string formatting/concatenation and then executed, "
                         "so input can change the query structure.", "CWE-89", "py-sqli", end=node.lineno)
        # --- command injection
        if fname in {"os.system", "os.popen", "commands.getoutput"} and arg0 is not None and not _const(arg0):
            self.add(node, C.VULNERABILITY, S.CRITICAL, "Command injection: shell command built from input",
                     f"{fname} runs its argument through the system shell; a non-constant argument allows "
                     "shell metacharacters to inject commands.", "CWE-78", "py-cmdi")
        if fname.startswith("subprocess.") and attr in SUBPROCESS:
            shell = _kw(node, "shell")
            if isinstance(shell, ast.Constant) and shell.value is True and arg0 is not None and not _const(arg0):
                self.add(node, C.VULNERABILITY, S.CRITICAL, "Command injection: subprocess with shell=True",
                         "A dynamic command string is executed with shell=True.", "CWE-78", "py-cmdi-shell")
        # --- code injection
        if fname in {"eval", "exec"} and arg0 is not None and not _const(arg0):
            self.add(node, C.VULNERABILITY, S.CRITICAL, f"Code injection: {fname} on dynamic input",
                     f"{fname} executes arbitrary Python built from runtime data.", "CWE-95", "py-eval")
        # --- deserialisation
        if fname in {"pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "dill.loads"}:
            self.add(node, C.VULNERABILITY, S.MAJOR, "Insecure deserialisation",
                     f"{fname} can execute arbitrary code while loading attacker-controlled bytes.",
                     "CWE-502", "py-pickle")
        if fname == "yaml.load":
            loader = _kw(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
            if loader is None or "Safe" not in _name(loader):
                self.add(node, C.VULNERABILITY, S.MAJOR, "Unsafe yaml.load",
                         "yaml.load without SafeLoader can construct arbitrary Python objects.", "CWE-502", "py-yaml")
        # --- weak crypto
        if fname in {"hashlib.md5", "hashlib.sha1"} or (fname == "hashlib.new" and isinstance(arg0, ast.Constant)
                                                        and str(arg0.value).lower() in {"md5", "sha1"}):
            ufs = _kw(node, "usedforsecurity")
            if not (isinstance(ufs, ast.Constant) and ufs.value is False):
                self.add(node, C.VULNERABILITY, S.MAJOR, "Weak hash algorithm",
                         "MD5/SHA-1 are broken for security use (collisions, fast brute force).", "CWE-327",
                         "py-weakhash")
        # --- TLS / debug
        verify = _kw(node, "verify")
        if fname.startswith(("requests.", "httpx.")) and isinstance(verify, ast.Constant) and verify.value is False:
            self.add(node, C.VULNERABILITY, S.MAJOR, "TLS certificate verification disabled",
                     "verify=False allows man-in-the-middle attacks.", "CWE-295", "py-tls")
        debug = _kw(node, "debug")
        if attr == "run" and isinstance(debug, ast.Constant) and debug.value is True:
            self.add(node, C.VULNERABILITY, S.MAJOR, "Debug mode enabled",
                     "Running with debug=True exposes an interactive debugger / stack traces.", "CWE-489",
                     "py-debug")
        # --- off-by-one: range(len(x) + 1)
        if fname == "range" and node.args:
            last = node.args[-1] if len(node.args) <= 2 else node.args[1]
            if isinstance(last, ast.BinOp) and isinstance(last.op, ast.Add) and _name(last.left) == "len" \
                    and isinstance(last.right, ast.Constant) and last.right.value == 1:
                self.add(node, C.BUG, S.MAJOR, "Off-by-one: loop runs past the end of the sequence",
                         "range(len(x) + 1) yields an index equal to len(x), which is out of bounds.", "CWE-193",
                         "py-off-by-one")
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        sl = node.slice
        if isinstance(sl, ast.Call) and _name(sl.func) == "len" and sl.args and \
                ast.dump(sl.args[0]) == ast.dump(node.value):
            self.add(node, C.BUG, S.MAJOR, "Off-by-one: index equals sequence length",
                     "x[len(x)] is always out of range; the last element is x[len(x) - 1].", "CWE-193",
                     "py-off-by-one-index")
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        val = node.value
        if isinstance(val, ast.Constant) and isinstance(val.value, str):
            for t in node.targets:
                name = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else ""
                looks_secret = any(p.search(val.value) for p in SECRET_VALUE)
                if looks_secret or (SECRET_NAME.search(name) and len(val.value) >= 8 and " " not in val.value
                                    and not val.value.startswith(("${", "<", "os.environ"))):
                    self.add(node, C.VULNERABILITY, S.CRITICAL, "Hard-coded secret",
                             f"'{name}' holds a literal credential committed to source control.", "CWE-798",
                             "py-secret")
        self.generic_visit(node)

    def visit_ExceptHandler(self, node: ast.ExceptHandler) -> None:
        only_pass = all(isinstance(s, ast.Pass) or (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant))
                        for s in node.body)
        if only_pass:
            self.add(node, C.CODE_SMELL, S.MINOR, "Exception swallowed",
                     "The exception is caught and silently ignored, hiding failures.", "CWE-390", "py-swallow")
        elif node.type is None:
            self.add(node, C.CODE_SMELL, S.MINOR, "Bare except",
                     "A bare except also catches SystemExit and KeyboardInterrupt.", "CWE-396", "py-bare-except")
        self.generic_visit(node)

    def visit_Global(self, node: ast.Global) -> None:
        self.add(node, C.CODE_SMELL, S.INFO, "Mutable global state",
                 f"Function rebinds module-level global(s) {', '.join(node.names)}.", "CWE-1108", "py-global")

    # ------------------------------------------------------------------ function-level
    def _function_smells(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        a = node.args
        is_method = bool(a.args) and a.args[0].arg in {"self", "cls"}
        n_params = len(a.posonlyargs) + len(a.args) + len(a.kwonlyargs) - (1 if is_method else 0)
        if n_params > MAX_PARAMS:
            self.add(node.lineno, C.CODE_SMELL, S.INFO, "Too many parameters",
                     f"{node.name} takes {n_params} parameters (limit {MAX_PARAMS}).", "CWE-1064", "py-params")
        length = (node.end_lineno or node.lineno) - node.lineno + 1
        if length > MAX_FUNC_LINES:
            self.add(node.lineno, C.CODE_SMELL, S.INFO, "Long function",
                     f"{node.name} is {length} lines long (limit {MAX_FUNC_LINES}).", None, "py-long-func")
        complexity = 1 + sum(1 for n in ast.walk(node) if isinstance(n, BRANCHES))
        if complexity > MAX_COMPLEXITY:
            self.add(node.lineno, C.CODE_SMELL, S.INFO, "High cyclomatic complexity",
                     f"{node.name} has cyclomatic complexity {complexity} (limit {MAX_COMPLEXITY}).", "CWE-1121",
                     "py-complexity")
        if re.search(r"[A-Z]", node.name) and not node.name.startswith("__"):
            self.add(node.lineno, C.CODE_SMELL, S.INFO, "Poor naming: function name not snake_case",
                     f"'{node.name}' does not follow PEP 8 naming.", None, "py-naming")
        self._nesting(node.body, 1)
        self._dead_code(node.body)

    def _nesting(self, body: list[ast.stmt], depth: int) -> None:
        for st in body:
            if isinstance(st, (ast.If, ast.For, ast.While, ast.With, ast.Try, ast.AsyncFor, ast.AsyncWith)):
                if depth > MAX_NESTING:
                    self.add(st.lineno, C.CODE_SMELL, S.INFO, "Excessively deep nesting",
                             f"Block nested {depth} levels deep (limit {MAX_NESTING}).", "CWE-1124", "py-nesting")
                    return
                for child in (getattr(st, "body", []), getattr(st, "orelse", []), getattr(st, "finalbody", [])):
                    self._nesting(child, depth + 1)
                for h in getattr(st, "handlers", []):
                    self._nesting(h.body, depth + 1)

    def _dead_code(self, body: list[ast.stmt]) -> None:
        for i, st in enumerate(body):
            if isinstance(st, (ast.Return, ast.Raise, ast.Continue, ast.Break)) and i + 1 < len(body):
                nxt = body[i + 1]
                self.add(nxt.lineno, C.CODE_SMELL, S.INFO, "Unreachable (dead) code",
                         "Statements after return/raise/continue/break never execute.", "CWE-561", "py-dead-code")
                break
            for child in (getattr(st, "body", None), getattr(st, "orelse", None)):
                if isinstance(child, list):
                    self._dead_code(child)

    def _null_and_leaks(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        # direct chain: d.get("k").lower() / re.match(...).group(1)
        for n in ast.walk(node):
            if isinstance(n, (ast.Attribute, ast.Subscript)) and isinstance(n.value, ast.Call):
                call = n.value
                cattr = call.func.attr if isinstance(call.func, ast.Attribute) else _name(call.func)
                if cattr in NULLABLE_CALLS and not (cattr == "get" and len(call.args) > 1):
                    self.add(n.lineno, C.BUG, S.MAJOR, "Possible None dereference",
                             f"{cattr}() can return None and the result is used without a check.", "CWE-476",
                             "py-null")
        # assigned then used without a guard in the same block
        self._null_assign(node.body)
        # resource leak: f = open(...) never closed and not used as context manager / returned
        closed = {_name(n.func.value) for n in ast.walk(node) if isinstance(n, ast.Call)
                  and isinstance(n.func, ast.Attribute) and n.func.attr == "close"}
        returned = {_name(n.value) for n in ast.walk(node) if isinstance(n, ast.Return) and n.value is not None}
        for n in ast.walk(node):
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and len(n.targets) == 1 \
                    and isinstance(n.targets[0], ast.Name) \
                    and _name(n.value.func) in {"open", "socket.socket", "sqlite3.connect", "urllib.request.urlopen"}:
                var = n.targets[0].id
                if var not in closed and var not in returned:
                    self.add(n, C.BUG, S.MAJOR, "Resource leak: handle never closed",
                             f"'{var}' is opened but never closed; use a with-block.", "CWE-775", "py-leak")

    def _null_assign(self, body: list[ast.stmt]) -> None:
        for i, st in enumerate(body):
            if isinstance(st, ast.Assign) and len(st.targets) == 1 and isinstance(st.targets[0], ast.Name) \
                    and isinstance(st.value, ast.Call):
                call = st.value
                cattr = call.func.attr if isinstance(call.func, ast.Attribute) else _name(call.func)
                if cattr in NULLABLE_CALLS and not (cattr == "get" and len(call.args) > 1):
                    var = st.targets[0].id
                    for later in body[i + 1:]:
                        if isinstance(later, (ast.If, ast.Assert, ast.While)) and \
                                any(isinstance(x, ast.Name) and x.id == var for x in ast.walk(later.test)):
                            break
                        if isinstance(later, ast.If) is False and any(
                                isinstance(x, (ast.Attribute, ast.Subscript)) and isinstance(x.value, ast.Name)
                                and x.value.id == var for x in ast.walk(later)):
                            self.add(later.lineno, C.BUG, S.MAJOR, "Possible None dereference",
                                     f"'{var}' comes from {cattr}() which can return None, and it is used "
                                     "without a None check.", "CWE-476", "py-null")
                            break
            for child in (getattr(st, "body", None), getattr(st, "orelse", None)):
                if isinstance(child, list):
                    self._null_assign(child)


def _module_checks(an: Analyzer, tree: ast.Module) -> None:
    # unused imports (module level)
    if not an.rel.endswith("__init__.py"):
        used = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | \
               {_name(n).split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
        exported = an.src.count("__all__") > 0
        for st in tree.body:
            if isinstance(st, (ast.Import, ast.ImportFrom)) and not exported:
                for alias in st.names:
                    nm = (alias.asname or alias.name).split(".")[0]
                    if nm != "*" and nm not in used:
                        an.add(st.lineno, C.CODE_SMELL, S.INFO, "Unused import",
                               f"'{nm}' is imported but never used.", "CWE-1164", "py-unused-import")
    # duplicated functions
    seen: dict[str, ast.AST] = {}
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)) and len(n.body) >= 3:
            sig = ast.dump(ast.Module(body=n.body, type_ignores=[]))
            if sig in seen:
                an.add(n.lineno, C.CODE_SMELL, S.INFO, "Duplicated code",
                       f"{n.name} duplicates {seen[sig].name} (line {seen[sig].lineno}).", "CWE-1041", "py-dup")
            else:
                seen[sig] = n


def analyse_file(base: Path, rel: str) -> list[dict]:
    source = (base / rel).read_text(errors="ignore")
    try:
        tree = ast.parse(source)
    except SyntaxError as exc:
        line = exc.lineno or 1
        return [make(base, tool="builtin", rule_id="cg:py-syntax", rel=rel, start=line, end=line,
                     category=C.ERROR, severity=S.MAJOR, title="Syntax error",
                     explanation=f"File does not parse: {exc.msg}.", fix="Fix the syntax error.")]
    an = Analyzer(base, rel, source)
    an.visit(tree)
    _module_checks(an, tree)
    return an.out


SECRET_FILE_PATTERNS = [
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github-token", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
    ("private-key", re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("generic-password", re.compile(r"(?i)\b(password|passwd|secret|api_key|token)\s*[:=]\s*['\"][^'\"\s]{8,}['\"]")),
]


def regex_secret_scan(base: Path, files: list[str]) -> list[dict]:
    """Fallback secret scanner for non-Python files when Gitleaks is not installed."""
    out = []
    for rel in files:
        if rel.endswith(".py"):
            continue  # Python files are covered by the AST rule
        try:
            lines = (base / rel).read_text(errors="ignore").splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines, 1):
            for rule, rx in SECRET_FILE_PATTERNS:
                if rx.search(line):
                    out.append(make(base, tool="secret-regex", rule_id=f"secrets:{rule}", rel=rel, start=i, end=i,
                                    category=C.VULNERABILITY, severity=S.CRITICAL,
                                    title=f"Hard-coded secret ({rule})",
                                    explanation="A credential is committed to source control.", cwe="CWE-798"))
                    break
    return out
