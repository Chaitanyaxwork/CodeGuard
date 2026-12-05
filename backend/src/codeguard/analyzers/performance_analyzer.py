"""Heuristic performance checks (Python AST). All findings are low-confidence hints, not measurements."""
from __future__ import annotations

import ast
from typing import Iterable, Iterator

from ..core.models import Category, Finding, Severity
from .base import FileContext, RuleMeta, python_rule, python_rules, run_rules, unique_findings
from .security_analyzer import _scope_nodes, _scopes, _target_names

P = Category.PERFORMANCE
M_NESTED = RuleMeta("PY-PERF-NESTED-LOOP", "Nested loops over collections (possible O(n·m))", P, Severity.INFO, 0.3,
                    "A loop over a collection contains another loop over a collection.",
                    "Run time grows with the product of the collection sizes.",
                    "If both collections can be large, index one in a dict/set or restructure the algorithm.",
                    "Only matters when both collections are large.")
M_MEMBER = RuleMeta("PY-PERF-LIST-MEMBERSHIP", "Membership test against a list inside a loop", P, Severity.MEDIUM, 0.5,
                    "'x in some_list' is a linear scan executed on every loop iteration.",
                    "Overall O(n·m) behaviour that is easy to turn into O(n).",
                    "Convert the list to a set (or dict) once before the loop.", "Only matters for larger lists.")
M_STRCAT = RuleMeta("PY-PERF-STRING-CONCAT", "String built by repeated += in a loop", P, Severity.LOW, 0.4,
                    "Repeated string concatenation in a loop can copy the string on every iteration.",
                    "Quadratic behaviour for large outputs on some interpreters.",
                    "Collect parts in a list and ''.join() them once.", "Only matters for large loops.")
M_N1 = RuleMeta("PY-PERF-IO-IN-LOOP", "Database/network call inside a loop (possible N+1)", P, Severity.MEDIUM, 0.35,
                "A query or request is issued once per iteration.", "Latency scales with the number of iterations (N+1 pattern).",
                "Batch the work: one query with IN (...), a join, prefetch/select_related, or a bulk API.",
                "Only an issue if the loop is large or the call is slow; batching may be impossible.")
M_BLOCKING = RuleMeta("PY-PERF-BLOCKING-IN-ASYNC", "Blocking call inside async function", P, Severity.MEDIUM, 0.7,
                      "A synchronous blocking call runs on the event loop thread.",
                      "The whole event loop stalls, hurting every concurrent request.",
                      "Use the async equivalent (asyncio.sleep, httpx.AsyncClient, aiofiles) or run_in_executor.")
M_RECOMPILE = RuleMeta("PY-PERF-REGEX-COMPILE-LOOP", "re.compile() inside a loop", P, Severity.LOW, 0.5,
                       "Compiling the same pattern repeatedly wastes time (the re cache helps but is bounded).",
                       "Unnecessary overhead per iteration.", "Compile once at module level.")
M_POP0 = RuleMeta("PY-PERF-LIST-POP-FRONT", "list.pop(0)/insert(0, …) in a loop", P, Severity.LOW, 0.4,
                  "Removing/inserting at the front of a list is O(n).", "Quadratic behaviour for long lists.",
                  "Use collections.deque.", "Only matters for long lists.")

_LOOPS = (ast.For, ast.AsyncFor, ast.While)
_IO_ATTRS = {"execute", "executemany", "fetchone", "fetchall", "commit"}
_IO_QUALS = {f"requests.{v}" for v in ("get", "post", "put", "delete", "head", "patch")} | {"urllib.request.urlopen"}
_BLOCKING = {"time.sleep", "urllib.request.urlopen", "subprocess.run", "subprocess.call", "subprocess.check_output",
             "input"} | _IO_QUALS


def _small_range(it: ast.AST) -> bool:
    return isinstance(it, ast.Call) and isinstance(it.func, ast.Name) and it.func.id == "range" and \
        len(it.args) == 1 and isinstance(it.args[0], ast.Constant) and isinstance(it.args[0].value, int) and it.args[0].value <= 10


def _collection_loop(n: ast.AST) -> bool:
    return isinstance(n, (ast.For, ast.AsyncFor)) and not _small_range(n.iter) and \
        not isinstance(n.iter, (ast.Tuple, ast.List, ast.Constant))


def _body_walk(loop: ast.AST) -> Iterator[ast.AST]:
    """Nodes inside a loop body, not entering nested function definitions."""
    stack = list(getattr(loop, "body", [])) + list(getattr(loop, "orelse", []))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            stack.extend(ast.iter_child_nodes(node))


def _loop_depth_findings(ctx: FileContext, loop: ast.AST, depth: int, reported: set[int]) -> Iterable[Finding]:
    for child in _body_walk(loop):
        if isinstance(child, _LOOPS) and id(child) not in reported and _collection_loop(loop) and _collection_loop(child):
            reported.add(id(child))
            yield ctx.finding(M_NESTED, loop.lineno, child.end_lineno, title=M_NESTED.title)  # type: ignore[attr-defined]
            return


@python_rule("performance")
def rule_loops(ctx: FileContext) -> Iterable[Finding]:
    assert ctx.tree is not None
    reported: set[int] = set()
    nested_reported_outer: set[int] = set()
    for scope in _scopes(ctx.tree):
        list_names: set[str] = set()
        str_names: set[str] = set()
        for node in _scope_nodes(scope):
            if isinstance(node, ast.Assign):
                v = node.value
                is_list = isinstance(v, (ast.List, ast.ListComp)) or (
                    isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id in {"list", "sorted"}) or (
                    isinstance(v, ast.Call) and isinstance(v.func, ast.Attribute) and v.func.attr in {"split", "splitlines"})
                is_str = (isinstance(v, ast.Constant) and isinstance(v.value, str)) or isinstance(v, ast.JoinedStr)
                for t in node.targets:
                    for nm in _target_names(t):
                        (list_names.add if is_list else list_names.discard)(nm)
                        (str_names.add if is_str else str_names.discard)(nm)
            if not isinstance(node, _LOOPS):
                continue
            if id(node) not in nested_reported_outer:
                for f in _loop_depth_findings(ctx, node, 2, reported):
                    nested_reported_outer.add(id(node))
                    yield f
            for inner in _body_walk(node):
                if isinstance(inner, ast.Compare):
                    for op, comp in zip(inner.ops, inner.comparators):
                        if isinstance(op, (ast.In, ast.NotIn)) and isinstance(comp, ast.Name) and comp.id in list_names:
                            yield ctx.finding(M_MEMBER, inner.lineno, details=f"'{comp.id}' looks like a list.")
                elif isinstance(inner, ast.AugAssign) and isinstance(inner.op, ast.Add) and \
                        isinstance(inner.target, ast.Name) and inner.target.id in str_names:
                    yield ctx.finding(M_STRCAT, inner.lineno)
                elif isinstance(inner, ast.Call):
                    q = ctx.resolve(inner.func) or ""
                    if (isinstance(inner.func, ast.Attribute) and inner.func.attr in _IO_ATTRS) or q in _IO_QUALS or \
                            q.endswith((".objects.get", ".objects.filter")):
                        yield ctx.finding(M_N1, inner.lineno)
                    elif q == "re.compile":
                        yield ctx.finding(M_RECOMPILE, inner.lineno)
                    elif isinstance(inner.func, ast.Attribute) and inner.func.attr in {"pop", "insert"} and inner.args \
                            and isinstance(inner.args[0], ast.Constant) and inner.args[0].value == 0:
                        yield ctx.finding(M_POP0, inner.lineno)


@python_rule("performance")
def rule_blocking_async(ctx: FileContext) -> Iterable[Finding]:
    assert ctx.tree is not None
    for fn in ast.walk(ctx.tree):
        if isinstance(fn, ast.AsyncFunctionDef):
            for node in _scope_nodes(fn):
                if isinstance(node, ast.Call):
                    q = ctx.resolve(node.func) or ""
                    if q in _BLOCKING:
                        yield ctx.finding(M_BLOCKING, node.lineno, details=f"{q}() blocks inside 'async def {fn.name}'.")


class PerformanceAnalyzer:
    name = "performance"

    def analyze(self, ctx: FileContext) -> list[Finding]:
        if ctx.tree is None:
            return []
        out: list[Finding] = []
        out.extend(run_rules(ctx, python_rules("performance")))
        return unique_findings(out)
