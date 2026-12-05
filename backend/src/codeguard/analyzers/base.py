"""Rule infrastructure. New rules plug in via decorators — the scan engine never needs editing.

    @python_rule("security")
    def my_rule(ctx):            # receives a FileContext
        for node in ast.walk(ctx.tree): ...
            yield ctx.finding(MY_META, node.lineno)

    register_pattern_rule(PatternRule(meta=..., regex=re.compile(...), languages={"javascript"}))
"""
from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field
from typing import Callable, Iterable, Optional

from ..core.models import Category, Finding, Severity, Source, make_finding_id
from ..core.redaction import redact

STATIC_DISCLAIMER = (
    " Static pattern finding: it flags a risky construct and does not prove the issue is exploitable."
)


@dataclass(frozen=True)
class RuleMeta:
    rule_id: str
    title: str
    category: Category
    severity: Severity
    confidence: float
    explanation: str
    impact: str
    recommendation: str
    conditions: str = ""
    cwe: Optional[str] = None


@dataclass
class FileContext:
    rel_path: str
    language: str
    support: str
    text: str
    lines: list[str]
    tree: Optional[ast.AST] = None
    syntax_error: Optional[SyntaxError] = None
    aliases: dict[str, str] = field(default_factory=dict)
    failures: list[str] = field(default_factory=list)   # rules that could not finish on this file (reported as warnings)

    @classmethod
    def build(cls, rel_path: str, language: str, support: str, text: str, lines: list[str]) -> "FileContext":
        ctx = cls(rel_path, language, support, text, lines)
        if language == "python":
            try:
                ctx.tree = ast.parse(text, filename=rel_path)
            except (SyntaxError, ValueError, RecursionError, MemoryError) as exc:
                ctx.syntax_error = exc if isinstance(exc, SyntaxError) else SyntaxError(str(exc))
            if ctx.tree is not None:
                ctx.aliases = _collect_aliases(ctx.tree)
        return ctx

    def excerpt(self, start: int, end: int, max_lines: int = 12) -> str:
        chunk = self.lines[start - 1:min(end, start - 1 + max_lines)]
        return redact("\n".join(chunk))

    def resolve(self, node: ast.AST) -> Optional[str]:
        """Dotted name of a Name/Attribute chain with import aliases resolved ('sp.run' -> 'subprocess.run')."""
        parts: list[str] = []
        cur = node
        while isinstance(cur, ast.Attribute):
            parts.append(cur.attr)
            cur = cur.value
        if isinstance(cur, ast.Name):
            parts.append(self.aliases.get(cur.id, cur.id))
            return ".".join(reversed(parts))
        return None

    def finding(self, meta: RuleMeta, line: int, end_line: Optional[int] = None, *, title: Optional[str] = None,
                details: str = "", confidence: Optional[float] = None, severity: Optional[Severity] = None) -> Finding:
        line = max(1, min(line, max(len(self.lines), 1)))
        end = max(line, min(end_line or line, max(len(self.lines), 1)))
        explanation = meta.explanation + (f" {details}" if details else "")
        if meta.category is Category.SECURITY:
            explanation += STATIC_DISCLAIMER
        return Finding(
            id=make_finding_id(self.rel_path, meta.rule_id, line, meta.category.value),
            title=title or meta.title,
            category=meta.category,
            severity=severity or meta.severity,
            confidence=confidence if confidence is not None else meta.confidence,
            source=Source.STATIC,
            file_path=self.rel_path,
            start_line=line,
            end_line=end,
            code_excerpt=self.excerpt(line, end),
            explanation=explanation,
            impact=meta.impact,
            conditions=meta.conditions,
            recommendation=meta.recommendation,
            rule_id=meta.rule_id,
            references=[meta.cwe] if meta.cwe else [],
        )


def _collect_aliases(tree: ast.AST) -> dict[str, str]:
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"
    return aliases


PythonRule = Callable[[FileContext], Iterable[Finding]]
_PY_RULES: dict[str, list[PythonRule]] = {"quality": [], "security": [], "performance": []}


def python_rule(group: str) -> Callable[[PythonRule], PythonRule]:
    """Register a Python AST rule in group 'quality', 'security' or 'performance'."""
    def deco(fn: PythonRule) -> PythonRule:
        _PY_RULES.setdefault(group, []).append(fn)
        return fn
    return deco


def python_rules(group: str) -> list[PythonRule]:
    return list(_PY_RULES.get(group, []))


@dataclass(frozen=True)
class PatternRule:
    meta: RuleMeta
    regex: "re.Pattern[str]"
    languages: Optional[frozenset[str]] = None       # None = every language
    exclude_languages: frozenset[str] = frozenset()
    scan_comments: bool = False                      # secrets & injection text matter inside comments too

    def applies_to(self, language: str) -> bool:
        return language not in self.exclude_languages and (self.languages is None or language in self.languages)


_PATTERN_RULES: list[PatternRule] = []


def register_pattern_rule(rule: PatternRule) -> PatternRule:
    _PATTERN_RULES.append(rule)
    return rule


def pattern_rules() -> list[PatternRule]:
    return list(_PATTERN_RULES)


_C_LIKE = {"javascript", "typescript", "java", "c", "cpp", "go", "rust", "csharp", "kotlin", "swift", "scala", "php"}


def code_only_lines(lines: list[str], language: str) -> list[str]:
    """Blank out comments (best effort, line-preserving) so code rules skip commented-out text."""
    out: list[str] = []
    in_block = False
    for raw in lines:
        line = raw
        if language in _C_LIKE:
            res, i = [], 0
            while i < len(line):
                if in_block:
                    end = line.find("*/", i)
                    if end == -1:
                        i = len(line)
                    else:
                        in_block, i = False, end + 2
                    continue
                if line.startswith("/*", i):
                    in_block, i = True, i + 2
                    continue
                if line.startswith("//", i) and not (i > 0 and line[i - 1] == ":"):
                    break
                res.append(line[i])
                i += 1
            line = "".join(res)
        elif language in {"python", "shell", "ruby"}:
            stripped = line.lstrip()
            if stripped.startswith("#"):
                line = ""
        out.append(line)
    return out


def run_rules(ctx: "FileContext", rules: list[PythonRule]) -> list[Finding]:
    """Run Python rules so that ONE failing rule (e.g. RecursionError on a hostile, absurdly deep expression)
    can never abort the scan. Findings produced before the failure are kept; the failure is recorded on the
    context and surfaced as a warning — never swallowed silently."""
    out: list[Finding] = []
    for rule in rules:
        try:
            out.extend(rule(ctx))
        except RecursionError:
            ctx.failures.append(f"{rule.__name__}: code is nested too deeply to analyse (RecursionError)")
        except Exception as exc:  # noqa: BLE001 — a rule bug must not take down the whole scan
            ctx.failures.append(f"{rule.__name__}: {type(exc).__name__}: {str(exc)[:120]}")
    return out


def unique_findings(findings: list[Finding]) -> list[Finding]:
    """Drop exact duplicates (same rule on the same line) produced by overlapping AST walks."""
    seen: set[tuple[Optional[str], int, str]] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.rule_id, f.start_line, f.title)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out
