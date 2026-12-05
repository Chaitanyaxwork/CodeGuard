"""Deterministic security rules.

Python: AST rules with light, intra-function taint tracking (heuristic — not whole-program).
Other languages: line-based regex rules on comment-stripped code. Findings are *pattern matches*,
never proof of exploitability.
"""
from __future__ import annotations

import ast
import re
from typing import Iterable, Iterator, Optional

from ..core.models import Category, Finding, Severity
from .base import (FileContext, PatternRule, RuleMeta, code_only_lines, pattern_rules, python_rule,
                   python_rules, register_pattern_rule, run_rules, unique_findings)

SEC = Category.SECURITY


def _m(rule_id: str, title: str, sev: Severity, conf: float, why: str, impact: str, fix: str,
       cond: str = "", cwe: Optional[str] = None) -> RuleMeta:
    return RuleMeta(rule_id, title, SEC, sev, conf, why, impact, fix, cond, cwe)


# --------------------------------------------------------------------------- Python metas
M_EVAL = _m("PY-SEC-EVAL", "Use of eval()/exec()", Severity.HIGH, 0.7,
            "eval()/exec() run arbitrary Python code built at runtime.",
            "If any part of the string is attacker-influenced, this is arbitrary code execution.",
            "Avoid eval/exec; use ast.literal_eval for literals or an explicit dispatch table.",
            "Exploitable only if untrusted data can reach the evaluated string.", "CWE-95")
M_OS_CMD = _m("PY-SEC-OS-COMMAND", "Shell command built from dynamic data", Severity.HIGH, 0.6,
              "os.system/os.popen pass a single string to the shell.",
              "Shell metacharacters in dynamic parts allow command injection.",
              "Use subprocess.run([...], shell=False) with an argument list, and validate inputs.",
              "Exploitable only if untrusted data reaches the command string.", "CWE-78")
M_SHELL_TRUE = _m("PY-SEC-SHELL-TRUE", "subprocess called with shell=True", Severity.HIGH, 0.65,
                  "shell=True runs the command through the shell, enabling injection via metacharacters.",
                  "Command injection if any part of the command is attacker-influenced.",
                  "Pass an argument list and leave shell=False.",
                  "Exploitable only if untrusted data reaches the command.", "CWE-78")
M_PICKLE = _m("PY-SEC-DESERIALIZE", "Unsafe deserialization (pickle/marshal/dill)", Severity.HIGH, 0.5,
              "Unpickling executes code embedded in the data stream.",
              "Loading attacker-controlled data leads to arbitrary code execution.",
              "Use a data-only format (JSON) or sign and verify the data before loading.",
              "Exploitable only if the serialized data can come from an untrusted source.", "CWE-502")
M_YAML = _m("PY-SEC-YAML-LOAD", "Insecure YAML loading", Severity.HIGH, 0.8,
            "yaml.load without SafeLoader can construct arbitrary Python objects.",
            "Loading untrusted YAML can execute code.", "Use yaml.safe_load (or Loader=yaml.SafeLoader).",
            "Exploitable only for untrusted YAML input.", "CWE-502")
M_WEAK_HASH = _m("PY-SEC-WEAK-HASH", "Weak hash algorithm (MD5/SHA-1)", Severity.MEDIUM, 0.5,
                 "MD5 and SHA-1 are cryptographically broken for collision resistance.",
                 "If used for passwords, signatures or integrity, attackers can forge or crack values.",
                 "Use SHA-256+ for integrity and a password KDF (argon2/bcrypt/scrypt) for passwords.",
                 "Harmless for non-security checksums; pass usedforsecurity=False to document that.", "CWE-327")
M_SQLI = _m("PY-SEC-SQL-INTERPOLATION", "SQL built with string interpolation", Severity.HIGH, 0.7,
            "The query text is assembled with f-strings, %, + or .format() before execution.",
            "Attacker-controlled values can alter the query (SQL injection).",
            "Use parameterized queries: cursor.execute('... WHERE id = %s', (value,)).",
            "Exploitable only if interpolated values are attacker-controlled.", "CWE-89")
M_HARDCODED = _m("PY-SEC-HARDCODED-CREDENTIAL", "Hardcoded credential", Severity.HIGH, 0.55,
                 "A secret-looking name is assigned a literal string value.",
                 "Anyone with repository access obtains the credential; rotation requires a code change.",
                 "Load secrets from environment variables or a secret manager and rotate the exposed value.",
                 "May be a false positive for test fixtures or placeholder values.", "CWE-798")
M_TEMPFILE = _m("PY-SEC-MKTEMP", "tempfile.mktemp() race condition", Severity.MEDIUM, 0.8,
                "mktemp returns a name without creating the file, creating a TOCTOU window.",
                "An attacker can pre-create or symlink the path.", "Use tempfile.mkstemp() or NamedTemporaryFile().",
                "", "CWE-377")
M_TLS = _m("PY-SEC-TLS-VERIFY", "TLS certificate verification disabled", Severity.MEDIUM, 0.8,
           "verify=False / unverified SSL context disables certificate validation.",
           "Connections are open to man-in-the-middle interception.", "Keep verification enabled; configure a CA bundle instead.",
           "", "CWE-295")
M_DEBUG = _m("PY-SEC-DEBUG-MODE", "Debug mode enabled in app.run()", Severity.MEDIUM, 0.6,
             "Flask/Werkzeug debug mode exposes an interactive debugger.",
             "In production this can lead to remote code execution.", "Disable debug outside local development.",
             "Only an issue if this code path runs in production.", "CWE-489")
M_AUTOESCAPE = _m("PY-SEC-AUTOESCAPE-OFF", "Jinja2 autoescape disabled", Severity.MEDIUM, 0.7,
                  "autoescape=False renders values without HTML escaping.", "Cross-site scripting if values are user-controlled.",
                  "Enable autoescape (select_autoescape).", "", "CWE-79")
M_EXTRACTALL = _m("PY-SEC-EXTRACTALL", "extractall() without path filtering", Severity.MEDIUM, 0.35,
                  "Archive extraction can write outside the target directory using '../' member names.",
                  "Arbitrary file overwrite when extracting untrusted archives.",
                  "Validate member paths or use tarfile's filter='data' (Python 3.12+).",
                  "Only for untrusted archives; zipfile sanitises names, tarfile historically did not.", "CWE-22")
M_CHMOD = _m("PY-SEC-CHMOD-WORLD", "World-writable file permissions", Severity.MEDIUM, 0.7,
             "chmod with 0o777/0o666 lets any local user modify the file.", "Local privilege escalation or tampering.",
             "Use the least permissive mode that works (e.g. 0o640).", "", "CWE-732")
M_T_EVAL = _m("PY-SEC-TAINT-EVAL", "Untrusted input reaches eval/exec", Severity.CRITICAL, 0.7,
              "Data from request/argv/input flows into code evaluation within this function.",
              "Remote or local arbitrary code execution.", "Never evaluate user input; parse it explicitly.",
              "Heuristic intra-function data-flow; confirm the value is not validated elsewhere.", "CWE-95")
M_T_CMD = _m("PY-SEC-TAINT-COMMAND", "Untrusted input reaches a shell command", Severity.HIGH, 0.65,
             "Data from request/argv/input flows into a shell command within this function.",
             "Command injection.", "Pass arguments as a list with shell=False and validate against an allow-list.",
             "Heuristic intra-function data-flow.", "CWE-78")
M_T_SQL = _m("PY-SEC-TAINT-SQL", "Untrusted input used as SQL text", Severity.HIGH, 0.65,
             "Data from request/argv/input is passed as the SQL statement.", "SQL injection.",
             "Use parameterized queries.", "Heuristic intra-function data-flow.", "CWE-89")
M_T_PATH = _m("PY-SEC-TAINT-PATH", "Untrusted input used in a file path (possible path traversal)", Severity.MEDIUM, 0.4,
              "Data from request/argv/input is used to build a file path without an obvious containment check.",
              "Reading or overwriting files outside the intended directory ('../').",
              "Resolve the path and verify it stays inside the base directory (Path.resolve + is_relative_to), "
              "or use secure_filename().", "Heuristic; a check elsewhere may already prevent this.", "CWE-22")
M_T_SSRF = _m("PY-SEC-TAINT-URL", "Untrusted input used as an outbound URL (possible SSRF)", Severity.MEDIUM, 0.4,
              "Data from request/argv/input chooses the URL of a server-side request.",
              "The server can be made to reach internal services.", "Validate against an allow-list of hosts/schemes.",
              "Heuristic intra-function data-flow.", "CWE-918")
M_T_SSTI = _m("PY-SEC-TAINT-TEMPLATE", "Untrusted input rendered as a template or marked safe", Severity.HIGH, 0.6,
              "Data from request/argv/input is rendered as template source or marked HTML-safe.",
              "Server-side template injection or XSS.", "Pass data as template variables; never mark user input safe.",
              "Heuristic intra-function data-flow.", "CWE-79")

_SQL_WORDS = re.compile(r"(?i)\b(select\b.+\bfrom|insert\s+into|update\b.+\bset|delete\s+from|drop\s+table|"
                        r"create\s+table|alter\s+table|\bwhere\b)")
_SQL_ATTRS = {"execute", "executemany", "executescript", "raw", "read_sql", "read_sql_query"}
_SECRET_NAME = re.compile(r"(?i)(pass(word|wd)?|pwd|secret|api_?key|apikey|access_?key|auth_?token|"
                          r"(?<![a-z])token|private_?key|client_secret|credential)")
_SECRET_EXCLUDE = re.compile(r"(?i)(expire|length|field|label|prompt|placeholder|hint|type|help|header|file|path|url|"
                             r"env|name|policy|regex|pattern|min|max|count|ttl|format|hash|salt|rounds|ref|id$)")
_PLACEHOLDER = re.compile(r"(?i)^(change.?me|password|secret|your[_-].*|example.*|dummy.*|test.*|todo|none|null|x{3,}|\*+|<.*>|\$\{.*|\{\{.*|%\(.*)$")
_TAINT_SANITIZERS = {"int", "float", "bool", "len", "basename", "secure_filename", "quote", "escape",
                     "UUID", "uuid4", "fullmatch", "isdigit", "bleach", "clean"}
_CMD_SINKS = {"os.system", "os.popen", "commands.getoutput", "subprocess.getoutput"}
_SUBPROCESS = {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output", "subprocess.Popen"}
_FILE_SINKS = {"open", "os.remove", "os.unlink", "os.rmdir", "os.rename", "os.mkdir", "os.makedirs", "os.listdir",
               "shutil.rmtree", "shutil.copy", "shutil.copyfile", "shutil.move", "send_file", "flask.send_file",
               "pathlib.Path", "os.path.join"}
_HTTP_SINKS = {f"requests.{v}" for v in ("get", "post", "put", "delete", "head", "request", "patch")} | \
              {f"httpx.{v}" for v in ("get", "post", "put", "delete", "head", "request", "patch")} | \
              {"urllib.request.urlopen", "urlopen"}
_ROUTE_ATTRS = {"route", "get", "post", "put", "delete", "patch", "websocket", "api_view"}


# --------------------------------------------------------------------------- helpers
def _const_text(node: ast.AST) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
    if isinstance(node, ast.BinOp):
        return _const_text(node.left) + _const_text(node.right)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return _const_text(node.func.value)
    return ""


def _is_const_expr(node: ast.AST) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.Tuple, ast.List)):
        return all(_is_const_expr(e) for e in node.elts)
    if isinstance(node, ast.BinOp):
        return _is_const_expr(node.left) and _is_const_expr(node.right)
    return False


def _is_interpolated_sql(node: ast.AST) -> bool:
    if not _SQL_WORDS.search(_const_text(node)):
        return False
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return not _is_const_expr(node)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return bool(node.args or node.keywords)
    return False


def _kw(call: ast.Call, name: str) -> Optional[ast.expr]:
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def _is_true(node: Optional[ast.expr]) -> bool:
    return isinstance(node, ast.Constant) and node.value is True


def _is_false(node: Optional[ast.expr]) -> bool:
    return isinstance(node, ast.Constant) and node.value is False


def _arg0(call: ast.Call) -> Optional[ast.expr]:
    return call.args[0] if call.args else None


def _is_constant_string(node: Optional[ast.expr]) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


# --------------------------------------------------------------------------- dangerous calls
@python_rule("security")
def rule_dangerous_calls(ctx: FileContext) -> Iterable[Finding]:
    assert ctx.tree is not None
    for node in ast.walk(ctx.tree):
        if not isinstance(node, ast.Call):
            continue
        q = ctx.resolve(node.func)
        if not q:
            continue
        a0 = _arg0(node)
        dynamic = a0 is not None and not _is_constant_string(a0)
        if q in {"eval", "exec"}:
            yield ctx.finding(M_EVAL, node.lineno, title=f"Use of {q}()",
                              severity=Severity.HIGH if dynamic else Severity.LOW,
                              confidence=0.7 if dynamic else 0.9,
                              details="" if dynamic else "The argument is a constant string, so this is lower risk.")
        elif q in _CMD_SINKS:
            yield ctx.finding(M_OS_CMD, node.lineno, title=f"{q}() with {'dynamic' if dynamic else 'constant'} command",
                              severity=Severity.HIGH if dynamic else Severity.LOW)
        elif q in _SUBPROCESS and _is_true(_kw(node, "shell")):
            yield ctx.finding(M_SHELL_TRUE, node.lineno,
                              severity=Severity.HIGH if dynamic else Severity.MEDIUM,
                              confidence=0.7 if dynamic else 0.5)
        elif q in {"pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "dill.load", "dill.loads",
                   "marshal.load", "marshal.loads", "jsonpickle.decode", "shelve.open"}:
            yield ctx.finding(M_PICKLE, node.lineno, title=f"Unsafe deserialization via {q}()")
        elif q in {"yaml.load", "yaml.load_all"}:
            loader = _kw(node, "Loader") or (node.args[1] if len(node.args) > 1 else None)
            lname = ctx.resolve(loader) if loader is not None else None
            if lname is None or lname.rsplit(".", 1)[-1] not in {"SafeLoader", "CSafeLoader"}:
                yield ctx.finding(M_YAML, node.lineno)
        elif q == "yaml.unsafe_load":
            yield ctx.finding(M_YAML, node.lineno, title="yaml.unsafe_load() used")
        elif q in {"hashlib.md5", "hashlib.sha1"} or (q == "hashlib.new" and a0 is not None and
                  isinstance(a0, ast.Constant) and str(a0.value).lower() in {"md5", "sha1"}):
            if _is_false(_kw(node, "usedforsecurity")):
                continue
            yield ctx.finding(M_WEAK_HASH, node.lineno)
        elif q == "tempfile.mktemp":
            yield ctx.finding(M_TEMPFILE, node.lineno)
        elif q.startswith("requests.") and _is_false(_kw(node, "verify")):
            yield ctx.finding(M_TLS, node.lineno)
        elif q in {"ssl._create_unverified_context", "ssl._create_default_https_context"}:
            yield ctx.finding(M_TLS, node.lineno)
        elif q.endswith(".run") and _is_true(_kw(node, "debug")):
            yield ctx.finding(M_DEBUG, node.lineno)
        elif q in {"jinja2.Environment", "Environment"} and _is_false(_kw(node, "autoescape")):
            yield ctx.finding(M_AUTOESCAPE, node.lineno)
        elif q.endswith(".extractall") and _kw(node, "filter") is None and not q.startswith("zipfile"):
            yield ctx.finding(M_EXTRACTALL, node.lineno)
        elif q == "os.chmod" and len(node.args) > 1 and isinstance(node.args[1], ast.Constant) \
                and node.args[1].value in (0o777, 0o666):
            yield ctx.finding(M_CHMOD, node.lineno)


# --------------------------------------------------------------------------- scope walking
def _scope_nodes(scope: ast.AST) -> Iterator[ast.AST]:
    """Pre-order (source order) walk of a scope without entering nested function bodies."""
    stack = [scope]
    first = True
    while stack:
        node = stack.pop()
        yield node
        if not first and isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue
        first = False
        stack.extend(reversed(list(ast.iter_child_nodes(node))))


def _scopes(tree: ast.AST) -> Iterator[ast.AST]:
    yield tree
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield n


def _target_names(target: ast.AST) -> list[str]:
    if isinstance(target, ast.Name):
        return [target.id]
    if isinstance(target, (ast.Tuple, ast.List)):
        return [n for e in target.elts for n in _target_names(e)]
    return []


@python_rule("security")
def rule_sql_interpolation(ctx: FileContext) -> Iterable[Finding]:
    assert ctx.tree is not None
    for scope in _scopes(ctx.tree):
        sql_names: dict[str, int] = {}
        for node in _scope_nodes(scope):
            if isinstance(node, ast.Assign) and _is_interpolated_sql(node.value):
                for t in node.targets:
                    for name in _target_names(t):
                        sql_names[name] = node.lineno
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name) and \
                    isinstance(node.op, ast.Add) and not _is_const_expr(node.value) and \
                    (node.target.id in sql_names or _SQL_WORDS.search(_const_text(node.value))):
                sql_names.setdefault(node.target.id, node.lineno)
            elif isinstance(node, ast.Call):
                fn = node.func
                q = ctx.resolve(fn) or ""
                is_sink = (isinstance(fn, ast.Attribute) and fn.attr in _SQL_ATTRS) or q in {"text", "sqlalchemy.text"}
                a0 = _arg0(node)
                if not is_sink or a0 is None:
                    continue
                if _is_interpolated_sql(a0):
                    yield ctx.finding(M_SQLI, node.lineno)
                elif isinstance(a0, ast.Name) and a0.id in sql_names:
                    yield ctx.finding(M_SQLI, node.lineno, details=f"The query variable '{a0.id}' was interpolated on line {sql_names[a0.id]}.")


def _looks_secret(name: str) -> bool:
    return bool(_SECRET_NAME.search(name)) and not _SECRET_EXCLUDE.search(name)


def _literal_secret(value: Optional[ast.AST]) -> bool:
    if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
        return False
    s = value.value
    return len(s) >= 6 and not any(c.isspace() for c in s) and not _PLACEHOLDER.match(s) and len(set(s)) > 2


@python_rule("security")
def rule_hardcoded_credentials(ctx: FileContext) -> Iterable[Finding]:
    assert ctx.tree is not None
    for node in ast.walk(ctx.tree):
        pairs: list[tuple[str, ast.AST, int]] = []
        if isinstance(node, ast.Assign):
            for t in node.targets:
                nm = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else None
                if nm:
                    pairs.append((nm, node.value, node.lineno))
        elif isinstance(node, ast.AnnAssign) and node.value is not None:
            t = node.target
            nm = t.id if isinstance(t, ast.Name) else t.attr if isinstance(t, ast.Attribute) else None
            if nm:
                pairs.append((nm, node.value, node.lineno))
        elif isinstance(node, ast.Call):
            pairs.extend((k.arg, k.value, k.value.lineno) for k in node.keywords if k.arg)
        elif isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                    pairs.append((k.value, v, k.lineno))
        for name, value, line in pairs:
            if _looks_secret(name) and _literal_secret(value):
                yield ctx.finding(M_HARDCODED, line, details=f"Variable/key: '{name}'.")


# --------------------------------------------------------------------------- taint
def _is_route_handler(fn: ast.AST) -> bool:
    if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
        return False
    for d in fn.decorator_list:
        target = d.func if isinstance(d, ast.Call) else d
        if isinstance(target, ast.Attribute) and target.attr in _ROUTE_ATTRS:
            return True
    return False


class _Taint:
    def __init__(self, ctx: FileContext, scope: ast.AST):
        self.ctx = ctx
        self.names: set[str] = set()
        if _is_route_handler(scope):
            args = scope.args  # type: ignore[attr-defined]
            for a in [*args.posonlyargs, *args.args, *args.kwonlyargs]:
                if a.arg not in {"self", "cls", "request", "db", "session"}:
                    self.names.add(a.arg)
        self.path_checked = False
        calls = {(self.ctx.resolve(n.func) or "") for n in _scope_nodes(scope) if isinstance(n, ast.Call)}
        attrs = {n.func.attr for n in _scope_nodes(scope) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)}
        if ({"os.path.realpath", "os.path.abspath"} & calls or "resolve" in attrs) and \
                ({"startswith", "is_relative_to"} & attrs or "os.path.commonpath" in calls):
            self.path_checked = True

    def is_source(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "input":
            return True
        if isinstance(node, (ast.Attribute, ast.Name)):
            q = self.ctx.resolve(node) or ""
            return q == "sys.argv" or q.startswith(("request.", "flask.request.")) or q in {"sys.stdin"}
        return False

    def tainted(self, node: Optional[ast.AST]) -> bool:
        if node is None:
            return False
        if isinstance(node, ast.Name):
            return node.id in self.names
        if self.is_source(node):
            return True
        if isinstance(node, ast.Call):
            q = self.ctx.resolve(node.func) or ""
            if q.rsplit(".", 1)[-1] in _TAINT_SANITIZERS:
                return False
            recv = node.func.value if isinstance(node.func, ast.Attribute) else None
            return self.tainted(recv) or any(self.tainted(a) for a in node.args) or \
                any(self.tainted(k.value) for k in node.keywords)
        if isinstance(node, (ast.Lambda, ast.ListComp, ast.GeneratorExp, ast.SetComp, ast.DictComp)):
            return False
        return any(self.tainted(c) for c in ast.iter_child_nodes(node))


@python_rule("security")
def rule_taint_sinks(ctx: FileContext) -> Iterable[Finding]:
    assert ctx.tree is not None
    for scope in _scopes(ctx.tree):
        t = _Taint(ctx, scope)
        for node in _scope_nodes(scope):
            if isinstance(node, ast.Assign) and t.tainted(node.value):
                for tgt in node.targets:
                    t.names.update(_target_names(tgt))
            elif isinstance(node, (ast.AugAssign, ast.AnnAssign)) and node.value is not None and t.tainted(node.value):
                t.names.update(_target_names(node.target))
            elif isinstance(node, (ast.For, ast.AsyncFor)) and t.tainted(node.iter):
                t.names.update(_target_names(node.target))
            elif isinstance(node, ast.Call):
                yield from _check_taint_call(ctx, t, node)


def _check_taint_call(ctx: FileContext, t: _Taint, node: ast.Call) -> Iterable[Finding]:
    q = ctx.resolve(node.func) or ""
    last = q.rsplit(".", 1)[-1]
    a0 = _arg0(node)
    if q in {"eval", "exec"} and t.tainted(a0):
        yield ctx.finding(M_T_EVAL, node.lineno)
    elif (q in _CMD_SINKS or (q in _SUBPROCESS and _is_true(_kw(node, "shell")))) and t.tainted(a0):
        yield ctx.finding(M_T_CMD, node.lineno, title=f"Untrusted input reaches {q}()")
    elif isinstance(node.func, ast.Attribute) and node.func.attr in _SQL_ATTRS and t.tainted(a0):
        yield ctx.finding(M_T_SQL, node.lineno)
    elif q in _FILE_SINKS and not t.path_checked and any(t.tainted(a) for a in node.args):
        yield ctx.finding(M_T_PATH, node.lineno, title=f"Untrusted input used in {q}() path")
    elif last == "send_from_directory" and len(node.args) > 1 and t.tainted(node.args[1]) and not t.path_checked:
        yield ctx.finding(M_T_PATH, node.lineno, title="Untrusted input used in send_from_directory() path")
    elif q in _HTTP_SINKS and t.tainted(a0):
        yield ctx.finding(M_T_SSRF, node.lineno, title=f"Untrusted input used as URL in {q}()")
    elif last in {"render_template_string", "Markup", "mark_safe"} and t.tainted(a0):
        yield ctx.finding(M_T_SSTI, node.lineno, title=f"Untrusted input passed to {last}()")


# --------------------------------------------------------------------------- pattern rules
def _p(rule_id: str, title: str, sev: Severity, conf: float, rx: str, why: str, impact: str, fix: str,
       langs: Optional[set[str]] = None, cond: str = "", cwe: Optional[str] = None,
       comments: bool = False, exclude: Optional[set[str]] = None) -> None:
    register_pattern_rule(PatternRule(
        meta=_m(rule_id, title, sev, conf, why, impact, fix, cond, cwe), regex=re.compile(rx),
        languages=frozenset(langs) if langs else None, exclude_languages=frozenset(exclude or ()),
        scan_comments=comments))


_JS = {"javascript", "typescript"}
_CL = {"c", "cpp"}
_SQLSTR = r"(?i)[\"'`]\s*(?:select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b[^\"'`]*[\"'`]\s*\+\s*[\w(]"

# secrets (all languages, including comments)
_p("GEN-SEC-AWS-KEY", "Hardcoded AWS access key", Severity.HIGH, 0.9, r"\bAKIA[0-9A-Z]{16}\b",
   "A string matching the AWS access key ID format is present.", "Leaked cloud credentials can be abused immediately.",
   "Revoke and rotate the key; load credentials from the environment or a secret manager.", cwe="CWE-798", comments=True)
_p("GEN-SEC-PRIVATE-KEY", "Private key material in source", Severity.CRITICAL, 0.95, r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----",
   "A PEM private key header is committed in source.", "Anyone with the code can impersonate the key owner.",
   "Remove it from history, rotate the key, and load it from a secret store.", cwe="CWE-321", comments=True)
_p("GEN-SEC-TOKEN", "Hardcoded API token", Severity.HIGH, 0.85,
   r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_\-]{35}|[sr]k_live_[0-9A-Za-z]{16,})\b",
   "A string matches a well-known API token format.", "Leaked tokens grant access to the issuing service.",
   "Revoke and rotate the token; use environment variables or a secret manager.", cwe="CWE-798", comments=True)
_p("GEN-SEC-HARDCODED-SECRET", "Possible hardcoded credential", Severity.HIGH, 0.5,
   r"""(?i)\b[\w.]*(?:password|passwd|pwd|secret|api_?key|apikey|access_?key|auth_?token|client_secret|private_?key)\w*\s*[:=]\s*["'](?!(?:change|your|example|dummy|test|todo|xxx|\*\*\*|<|\$\{|\{\{|%\())[^"'\s]{6,}["']""",
   "A secret-looking name is assigned a literal value.", "Anyone with repository access obtains the credential.",
   "Load secrets from the environment or a secret manager.", cond="May be a placeholder or test value.",
   cwe="CWE-798", exclude={"python"})
_p("GEN-SEC-PROMPT-INJECTION-TEXT", "Text resembling a prompt-injection attempt", Severity.INFO, 0.3,
   r"(?i)(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|prompts|rules)"
   r"|you\s+are\s+now\s+(?:an?\s+)?(?:ai|assistant|model|dan)\b|(?:reveal|print|show)\s+(?:the\s+)?system\s+prompt|new\s+instructions\s*:",
   "The file contains wording aimed at steering an AI reviewer. CodeGuard treats all scanned text as data and ignores it.",
   "Possible attempt to manipulate AI-assisted review tooling.", "Review why this text is present; remove it if unintended.",
   comments=True)
# JavaScript / TypeScript
_p("JS-SEC-EVAL", "Dynamic code evaluation (eval / new Function)", Severity.HIGH, 0.6, r"(?<![.\w])eval\s*\(|\bnew\s+Function\s*\(",
   "eval()/Function() execute strings as code.", "Arbitrary code execution if attacker data reaches the string.",
   "Avoid dynamic evaluation; use JSON.parse or explicit logic.", _JS, "Exploitable only with untrusted input.", "CWE-95")
_p("JS-SEC-TIMER-STRING", "setTimeout/setInterval with a string", Severity.MEDIUM, 0.6, r"\bset(?:Timeout|Interval)\s*\(\s*[\"'`]",
   "Timer functions given a string evaluate it like eval().", "Code injection if the string is dynamic.",
   "Pass a function instead.", _JS, cwe="CWE-95")
_p("JS-SEC-INNERHTML", "Assignment to innerHTML/outerHTML", Severity.MEDIUM, 0.5,
   r"\.(?:inner|outer)HTML\s*\+?=(?!\s*(?:\"\"|''|``)\s*;?\s*$)",
   "HTML is parsed from a string, executing embedded scripts/handlers.", "Cross-site scripting if the value contains untrusted data.",
   "Use textContent, or sanitise with a vetted library (e.g. DOMPurify).", _JS, "Only if the value includes untrusted data.", "CWE-79")
_p("JS-SEC-DOCWRITE", "document.write / dangerouslySetInnerHTML", Severity.MEDIUM, 0.5,
   r"\bdocument\.write(?:ln)?\s*\(|dangerouslySetInnerHTML",
   "Raw HTML injection APIs bypass framework escaping.", "Cross-site scripting.", "Prefer safe DOM APIs / sanitise input.",
   _JS, cwe="CWE-79")
_p("JS-SEC-EXEC", "child_process exec with dynamic command", Severity.HIGH, 0.55,
   r"(?:child_process\.|(?<![.\w]))(?:exec|execSync)\s*\(\s*(?:`[^`]*\$\{|[\"'][^\"']*[\"']\s*\+|[A-Za-z_$][\w$.]*\s*[,)])",
   "exec() runs the command through a shell.", "Command injection with attacker-influenced parts.",
   "Use execFile/spawn with an argument array and no shell.", _JS, "Only with untrusted input.", "CWE-78")
_p("JS-SEC-WEAK-HASH", "Weak hash (MD5/SHA-1)", Severity.MEDIUM, 0.5, r"createHash\(\s*[\"'](?:md5|sha1)[\"']\s*\)",
   "MD5/SHA-1 are broken for security use.", "Forgeable integrity or crackable passwords.",
   "Use SHA-256+ or a password KDF (argon2/bcrypt).", _JS, "Fine for non-security checksums.", "CWE-327")
_p("JS-SEC-TLS", "TLS verification disabled", Severity.MEDIUM, 0.8,
   r"rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0",
   "Certificate validation is turned off.", "Man-in-the-middle interception.", "Keep verification enabled.", _JS, cwe="CWE-295")
# Java
_p("JAVA-SEC-EXEC", "Runtime.exec with dynamic command", Severity.HIGH, 0.5,
   r"Runtime\.getRuntime\(\)\.exec\s*\(\s*(?:\"[^\"]*\"\s*\+|[^\")]*\+|[A-Za-z_]\w*\s*\))",
   "A command string is built dynamically.", "Command injection.", "Use ProcessBuilder with an argument list and validate input.",
   {"java"}, "Only with untrusted input.", "CWE-78")
_p("JAVA-SEC-WEAK-HASH", "Weak digest (MD5/SHA-1)", Severity.MEDIUM, 0.5, r"MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-?1)\"",
   "MD5/SHA-1 are broken for security use.", "Forgeable integrity or crackable passwords.", "Use SHA-256+ / a password KDF.",
   {"java"}, "Fine for non-security checksums.", "CWE-327")
_p("JAVA-SEC-WEAK-CIPHER", "Weak cipher or ECB mode", Severity.MEDIUM, 0.55,
   r"Cipher\.getInstance\(\s*\"(?:DES|DESede|RC4|RC2|AES/ECB[^\"]*|AES)\"",
   "DES/RC4 are broken and ECB mode leaks plaintext patterns (bare 'AES' defaults to ECB).",
   "Ciphertext can be attacked or patterns revealed.", "Use AES/GCM/NoPadding with a unique IV.", {"java"}, cwe="CWE-327")
_p("JAVA-SEC-DESERIALIZE", "Java native deserialization", Severity.HIGH, 0.4, r"new\s+ObjectInputStream\s*\(",
   "ObjectInputStream.readObject can instantiate attacker-chosen classes.", "Remote code execution via gadget chains.",
   "Avoid native serialization or use a strict ObjectInputFilter allow-list.", {"java"}, "Only for untrusted streams.", "CWE-502")
# SQL concatenation (JS/TS/Java/C/C++)
_p("GEN-SEC-SQL-CONCAT", "SQL built with string concatenation", Severity.HIGH, 0.5, _SQLSTR,
   "A SQL statement is concatenated with a dynamic value.", "SQL injection if the value is attacker-controlled.",
   "Use parameterized queries / prepared statements.", _JS | {"java", "c", "cpp"}, "Only with untrusted values.", "CWE-89")
_p("JS-SEC-SQL-TEMPLATE", "SQL built with template literal", Severity.HIGH, 0.55,
   r"(?i)`[^`]*\b(?:select\s.+\sfrom|insert\s+into|update\s+\w+\s+set|delete\s+from)\b[^`]*\$\{",
   "A SQL statement is built with ${} interpolation.", "SQL injection if the value is attacker-controlled.",
   "Use parameterized queries.", _JS, "Only with untrusted values.", "CWE-89")
# C / C++
_p("C-SEC-GETS", "Use of gets()", Severity.CRITICAL, 0.9, r"(?<![.\w])gets\s*\(",
   "gets() cannot limit input length (removed from C11).", "Guaranteed buffer overflow on long input.",
   "Use fgets(buf, sizeof buf, stdin).", _CL, cwe="CWE-242")
_p("C-SEC-UNBOUNDED-COPY", "Unbounded string copy (strcpy/strcat)", Severity.HIGH, 0.45,
   r"(?<![.\w])(?:strcpy|strcat|wcscpy|wcscat|stpcpy)\s*\(",
   "These functions do not check destination size.", "Buffer overflow if the source is longer than the destination.",
   "Use snprintf/strlcpy or size-checked copies.", _CL, "Only if source length is not bounded elsewhere.", "CWE-120")
_p("C-SEC-SPRINTF", "sprintf/vsprintf without bounds", Severity.MEDIUM, 0.5, r"(?<![.\w])v?sprintf\s*\(",
   "sprintf writes without a size limit.", "Buffer overflow.", "Use snprintf/vsnprintf.", _CL, cwe="CWE-120")
_p("C-SEC-SCANF-S", "scanf %s without width", Severity.HIGH, 0.6, r"(?<![.\w])[fs]?scanf\s*\(\s*(?:[^,\"]*,\s*)?\"[^\"]*%s",
   "%s reads an unbounded string.", "Buffer overflow.", "Specify a field width (e.g. %63s) or use fgets.", _CL, cwe="CWE-120")
_p("C-SEC-SYSTEM", "system()/popen() with dynamic command", Severity.HIGH, 0.5,
   r"(?<![.\w])(?:system|popen)\s*\(\s*[^\")\s]",
   "A shell command is built from non-literal data.", "Command injection.", "Avoid the shell; use execv-family with validated args.",
   _CL, "Only with untrusted input.", "CWE-78")
_p("C-SEC-TEMPNAM", "Insecure temporary file name (mktemp/tmpnam)", Severity.MEDIUM, 0.7, r"(?<![.\w])(?:mktemp|tmpnam|tempnam)\s*\(",
   "These functions return predictable names without creating the file.", "Race condition / symlink attacks.", "Use mkstemp().",
   _CL, cwe="CWE-377")
_p("C-SEC-FORMAT-STRING", "Possible format-string vulnerability", Severity.MEDIUM, 0.4,
   r"(?<![.\w])printf\s*\(\s*[A-Za-z_][\w\[\].>-]*\s*\)\s*;|(?<![.\w])fprintf\s*\(\s*\w+\s*,\s*[A-Za-z_][\w\[\].>-]*\s*\)\s*;",
   "A non-literal is used as the format string.", "Memory disclosure or corruption if attacker-controlled.",
   "Use printf(\"%s\", value).", _CL, "Only if the string is attacker-controlled.", "CWE-134")


class SecurityAnalyzer:
    name = "security"
    MAX_PER_RULE = 25

    def analyze(self, ctx: FileContext) -> list[Finding]:
        out: list[Finding] = []
        if ctx.tree is not None:
            out.extend(run_rules(ctx, python_rules("security")))
        code = code_only_lines(ctx.lines, ctx.language)
        for pr in pattern_rules():
            if not pr.applies_to(ctx.language):
                continue
            src = ctx.lines if pr.scan_comments else code
            hits = 0
            for i, line in enumerate(src, start=1):
                if line and pr.regex.search(line):
                    out.append(ctx.finding(pr.meta, i))
                    hits += 1
                    if hits >= self.MAX_PER_RULE:
                        break
        return unique_findings(out)
