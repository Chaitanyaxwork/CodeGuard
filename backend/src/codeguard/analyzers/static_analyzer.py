"""General (non-security, non-performance) deterministic checks: bugs and maintainability."""
from __future__ import annotations

import ast
from typing import Iterable

from ..core.models import Category, Finding, Severity
from .base import FileContext, RuleMeta, python_rule, python_rules, run_rules, unique_findings

M_SYNTAX = RuleMeta("PY-BUG-SYNTAX", "Python file does not parse", Category.BUG, Severity.MEDIUM, 0.6,
    "The file could not be parsed as Python 3, so no AST-based rules ran on it.",
    "Code that fails to parse cannot run; other checks on this file are skipped.",
    "Fix the syntax error, or confirm the file targets a different Python version.",
    "May be a false positive if the file uses syntax from another Python version or a template language.")
M_BARE_EXCEPT = RuleMeta("PY-MNT-BARE-EXCEPT", "Bare 'except:' clause", Category.MAINTAINABILITY, Severity.MEDIUM, 0.9,
    "A bare except catches everything including KeyboardInterrupt and SystemExit.",
    "Real errors and interrupts are silently handled, hiding bugs and making the program hard to stop.",
    "Catch the specific exceptions you expect, or at minimum 'except Exception' with logging.")
M_SWALLOW = RuleMeta("PY-EDGE-SWALLOWED", "Exception swallowed without handling", Category.EDGE_CASE, Severity.LOW, 0.7,
    "A broad exception handler does nothing with the error (pass / continue / ...).",
    "Failures vanish silently; the program continues in an unknown state.",
    "Log the exception or handle it explicitly; narrow the exception type.")
M_MUTABLE_DEFAULT = RuleMeta("PY-BUG-MUTABLE-DEFAULT", "Mutable default argument", Category.BUG, Severity.MEDIUM, 0.9,
    "Default argument values are evaluated once at definition time, so a list/dict/set default is shared across calls.",
    "State leaks between calls, producing hard-to-trace incorrect results.",
    "Use None as the default and create the container inside the function.",
    "Only a bug if the function mutates the default or returns it.")
M_IS_LITERAL = RuleMeta("PY-BUG-IS-LITERAL", "Identity comparison with a literal", Category.BUG, Severity.MEDIUM, 0.8,
    "'is' / 'is not' compares object identity; comparing with str/int/bytes literals depends on interning.",
    "Comparisons may be wrong depending on interpreter internals.", "Use == / != for value comparison.")
M_NONE_EQ = RuleMeta("PY-MNT-NONE-EQ", "Comparison to None with ==/!=", Category.MAINTAINABILITY, Severity.LOW, 0.8,
    "None should be compared by identity.", "Objects overriding __eq__ can give surprising results.",
    "Use 'is None' / 'is not None'.")
M_UNREACHABLE = RuleMeta("PY-BUG-UNREACHABLE", "Unreachable code after return/raise/break/continue", Category.BUG, Severity.LOW, 0.8,
    "Statements after an unconditional jump never execute.", "Dead code that probably hides a logic error.",
    "Remove the dead code or fix the control flow.")
M_ASSERT_TUPLE = RuleMeta("PY-BUG-ASSERT-TUPLE", "assert on a non-empty tuple is always true", Category.BUG, Severity.LOW, 0.9,
    "assert (condition, 'message') asserts a non-empty tuple, which is always truthy.",
    "The assertion can never fail.", "Write: assert condition, 'message'.")
M_LONG_FUNC = RuleMeta("PY-MNT-LONG-FUNCTION", "Very long function", Category.MAINTAINABILITY, Severity.LOW, 0.8,
    "The function exceeds 80 lines.", "Hard to read, test and review.", "Split into smaller, focused functions.")
M_COMPLEX = RuleMeta("PY-MNT-COMPLEXITY", "High cyclomatic complexity", Category.MAINTAINABILITY, Severity.LOW, 0.8,
    "The function has an estimated cyclomatic complexity above 15.", "Many paths make bugs likely and testing hard.",
    "Extract helpers or simplify branching.")
M_MANY_ARGS = RuleMeta("PY-MNT-MANY-PARAMS", "Too many parameters", Category.MAINTAINABILITY, Severity.LOW, 0.7,
    "The function takes more than 7 parameters.", "Call sites are error-prone and the function likely does too much.",
    "Group related parameters into a dataclass or split the function.")

_FUNCS = (ast.FunctionDef, ast.AsyncFunctionDef)
_MUTABLE_CALLS = {"list", "dict", "set", "defaultdict", "deque"}


def _is_mutable_default(node: ast.expr) -> bool:
    if isinstance(node, (ast.List, ast.Dict, ast.Set, ast.ListComp, ast.DictComp, ast.SetComp)):
        return True
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in _MUTABLE_CALLS


def complexity(fn: ast.AST) -> int:
    score = 1
    for n in ast.walk(fn):
        if isinstance(n, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.ExceptHandler, ast.IfExp, ast.comprehension)):
            score += 1
        elif isinstance(n, ast.BoolOp):
            score += len(n.values) - 1
    return score


@python_rule("quality")
def rule_functions(ctx: FileContext) -> Iterable[Finding]:
    assert ctx.tree is not None
    for node in ast.walk(ctx.tree):
        if not isinstance(node, _FUNCS):
            continue
        for default in [*node.args.defaults, *[d for d in node.args.kw_defaults if d is not None]]:
            if _is_mutable_default(default):
                yield ctx.finding(M_MUTABLE_DEFAULT, default.lineno, details=f"In function '{node.name}'.")
        n_params = len(node.args.args) + len(node.args.kwonlyargs) + len(node.args.posonlyargs)
        if n_params > 7:
            yield ctx.finding(M_MANY_ARGS, node.lineno, details=f"'{node.name}' takes {n_params} parameters.")
        length = (node.end_lineno or node.lineno) - node.lineno + 1
        if length > 80:
            yield ctx.finding(M_LONG_FUNC, node.lineno, node.end_lineno, details=f"'{node.name}' is {length} lines long.")
        cx = complexity(node)
        if cx > 15:
            yield ctx.finding(M_COMPLEX, node.lineno, details=f"'{node.name}' has estimated complexity {cx}.")


@python_rule("quality")
def rule_exceptions_and_compares(ctx: FileContext) -> Iterable[Finding]:
    assert ctx.tree is not None
    for node in ast.walk(ctx.tree):
        if isinstance(node, ast.ExceptHandler):
            swallowed = all(isinstance(s, (ast.Pass, ast.Continue)) or
                            (isinstance(s, ast.Expr) and isinstance(s.value, ast.Constant) and s.value.value is Ellipsis)
                            for s in node.body)
            broad = node.type is None or (isinstance(node.type, ast.Name) and node.type.id in {"Exception", "BaseException"})
            if node.type is None:
                yield ctx.finding(M_BARE_EXCEPT, node.lineno, details="The handler also swallows the error." if swallowed else "")
            elif broad and swallowed:
                yield ctx.finding(M_SWALLOW, node.lineno)
        elif isinstance(node, ast.Compare):
            for op, right in zip(node.ops, node.comparators):
                if isinstance(op, (ast.Is, ast.IsNot)):
                    for side in (node.left, right):
                        if isinstance(side, ast.Constant) and isinstance(side.value, (str, bytes, int, float)) \
                                and not isinstance(side.value, bool):
                            yield ctx.finding(M_IS_LITERAL, node.lineno)
                            break
                elif isinstance(op, (ast.Eq, ast.NotEq)) and \
                        (isinstance(right, ast.Constant) and right.value is None):
                    yield ctx.finding(M_NONE_EQ, node.lineno)
        elif isinstance(node, ast.Assert) and isinstance(node.test, ast.Tuple) and node.test.elts:
            yield ctx.finding(M_ASSERT_TUPLE, node.lineno)
        body = getattr(node, "body", None)
        if isinstance(body, list):
            for stmt_list in (body, getattr(node, "orelse", None), getattr(node, "finalbody", None)):
                if not isinstance(stmt_list, list):
                    continue
                for i, stmt in enumerate(stmt_list[:-1]):
                    if isinstance(stmt, (ast.Return, ast.Raise, ast.Break, ast.Continue)):
                        nxt = stmt_list[i + 1]
                        yield ctx.finding(M_UNREACHABLE, nxt.lineno, getattr(nxt, "end_lineno", None))
                        break


class StaticAnalyzer:
    name = "static"

    def analyze(self, ctx: FileContext) -> list[Finding]:
        if ctx.language != "python":
            return []
        if ctx.syntax_error is not None:
            err = ctx.syntax_error
            return [ctx.finding(M_SYNTAX, err.lineno or 1, details=f"Parser said: {err.msg}.")]
        out: list[Finding] = []
        out.extend(run_rules(ctx, python_rules("quality")))
        return unique_findings(out)
