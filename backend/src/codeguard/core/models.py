"""Core data models with strict validation (stdlib only).

Design note: the project brief suggested Pydantic. The core engine deliberately uses
dataclasses plus explicit validators so it has zero third-party dependencies (smaller
supply-chain surface for a privacy tool). The validators below are the single place
where untrusted data — LLM output or report files — is checked.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Mapping, Optional

from .exceptions import ValidationError

TITLE_MAX = 200
TEXT_MAX = 2000
CODE_MAX = 4000


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        """0 = most severe."""
        return SEVERITY_ORDER.index(self)

    def capped_at(self, cap: "Severity") -> "Severity":
        """Return the less severe of self and cap."""
        return self if self.rank >= cap.rank else cap


SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


class Category(str, Enum):
    BUG = "bug"
    SECURITY = "security"
    PERFORMANCE = "performance"
    MAINTAINABILITY = "maintainability"
    EDGE_CASE = "edge_case"


class Source(str, Enum):
    STATIC = "static"
    AI = "ai"


_SEVERITY_ALIASES = {
    "WARNING": "MEDIUM", "ERROR": "HIGH", "MAJOR": "HIGH", "MINOR": "LOW",
    "NOTE": "INFO", "WARN": "MEDIUM", "MODERATE": "MEDIUM",
}
_CATEGORY_ALIASES = {
    "bugs": "bug", "logic": "bug", "logical": "bug", "logic_error": "bug", "correctness": "bug",
    "vulnerability": "security", "vulnerabilities": "security", "sec": "security",
    "perf": "performance", "efficiency": "performance",
    "maintainability": "maintainability", "code_smell": "maintainability", "smell": "maintainability",
    "style": "maintainability", "readability": "maintainability", "quality": "maintainability",
    "edge_case": "edge_case", "edge_cases": "edge_case", "edgecase": "edge_case",
    "robustness": "edge_case", "reliability": "edge_case", "error_handling": "edge_case",
}


def coerce_severity(value: Any) -> Severity:
    if isinstance(value, Severity):
        return value
    if isinstance(value, str):
        key = value.strip().upper()
        key = _SEVERITY_ALIASES.get(key, key)
        try:
            return Severity(key)
        except ValueError:
            pass
    raise ValidationError(f"invalid severity: {value!r}")


def coerce_category(value: Any) -> Category:
    if isinstance(value, Category):
        return value
    if isinstance(value, str):
        key = value.strip().lower().replace(" ", "_").replace("-", "_")
        key = _CATEGORY_ALIASES.get(key, key)
        try:
            return Category(key)
        except ValueError:
            pass
    raise ValidationError(f"invalid category: {value!r}")


def coerce_confidence(value: Any) -> float:
    if isinstance(value, bool):
        raise ValidationError(f"invalid confidence: {value!r}")
    if isinstance(value, str):
        try:
            value = float(value.strip().rstrip("%"))
        except ValueError:
            raise ValidationError(f"invalid confidence: {value!r}") from None
    if not isinstance(value, (int, float)):
        raise ValidationError(f"invalid confidence: {value!r}")
    value = float(value)
    if value != value:  # NaN
        raise ValidationError("confidence is NaN")
    if 1.0 < value <= 100.0:  # model answered with a percentage
        value /= 100.0
    if not 0.0 <= value <= 1.0:
        raise ValidationError(f"confidence out of range: {value}")
    return round(value, 3)


def coerce_line(value: Any, name: str = "line") -> int:
    if isinstance(value, bool):
        raise ValidationError(f"invalid {name}: {value!r}")
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value.strip())
    if not isinstance(value, int) or value < 1:
        raise ValidationError(f"invalid {name}: {value!r}")
    return value


def coerce_text(value: Any, name: str, max_len: int = TEXT_MAX, required: bool = False) -> str:
    if value is None:
        if required:
            raise ValidationError(f"missing {name}")
        return ""
    if not isinstance(value, str):
        raise ValidationError(f"{name} must be a string, got {type(value).__name__}")
    value = value.strip()
    if required and not value:
        raise ValidationError(f"empty {name}")
    if len(value) > max_len:
        value = value[: max_len - 1] + "…"
    return value


@dataclass
class SuggestedFix:
    original_code: str
    replacement_code: str
    explanation: str = ""
    expected_benefit: str = ""
    compatibility_notes: str = ""

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "SuggestedFix":
        if not isinstance(data, Mapping):
            raise ValidationError("suggested_fix must be an object")
        original = data.get("original_code")
        replacement = data.get("replacement_code")
        if not isinstance(original, str) or not original.strip():
            raise ValidationError("suggested_fix.original_code must be a non-empty string")
        if not isinstance(replacement, str):
            raise ValidationError("suggested_fix.replacement_code must be a string")
        if len(original) > CODE_MAX or len(replacement) > CODE_MAX:
            raise ValidationError("suggested_fix code too large")
        return cls(
            original_code=original,
            replacement_code=replacement,
            explanation=coerce_text(data.get("explanation"), "fix.explanation"),
            expected_benefit=coerce_text(data.get("expected_benefit"), "fix.expected_benefit"),
            compatibility_notes=coerce_text(data.get("compatibility_notes"), "fix.compatibility_notes"),
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "original_code": self.original_code,
            "replacement_code": self.replacement_code,
            "explanation": self.explanation,
            "expected_benefit": self.expected_benefit,
            "compatibility_notes": self.compatibility_notes,
        }


def make_finding_id(file_path: str, key: str, start_line: int, category: str) -> str:
    digest = hashlib.sha1(f"{file_path}|{key}|{start_line}|{category}".encode("utf-8"), usedforsecurity=False).hexdigest()
    return "CG-" + digest[:10].upper()


@dataclass
class Finding:
    id: str
    title: str
    category: Category
    severity: Severity
    confidence: float
    source: Source
    file_path: str
    start_line: int
    end_line: int
    code_excerpt: str = ""
    explanation: str = ""
    impact: str = ""
    conditions: str = ""
    recommendation: str = ""
    rule_id: Optional[str] = None
    fix: Optional[SuggestedFix] = None
    references: list[str] = field(default_factory=list)
    corroborated_by: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.start_line < 1 or self.end_line < self.start_line:
            raise ValidationError(f"invalid line range {self.start_line}-{self.end_line}")

    @property
    def is_ai_assessment(self) -> bool:
        return self.source is Source.AI

    @property
    def assessment(self) -> str:
        if self.is_ai_assessment:
            return "AI assessment — unverified model opinion, not a proven vulnerability"
        if self.category is Category.SECURITY:
            return "Static pattern match — indicates a risky construct, not proven exploitability"
        return "Static rule match — deterministic check; verify before acting"

    def overlaps(self, other: "Finding") -> bool:
        return (
            self.file_path == other.file_path
            and self.start_line <= other.end_line
            and other.start_line <= self.end_line
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "category": self.category.value,
            "severity": self.severity.value,
            "confidence": self.confidence,
            "source": self.source.value,
            "assessment": self.assessment,
            "rule_id": self.rule_id,
            "file_path": self.file_path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "code_excerpt": self.code_excerpt,
            "explanation": self.explanation,
            "impact": self.impact,
            "conditions": self.conditions,
            "recommendation": self.recommendation,
            "fix": self.fix.to_dict() if self.fix else None,
            "references": list(self.references),
            "corroborated_by": list(self.corroborated_by),
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Finding":
        """Strictly validate a finding loaded from a report file."""
        if not isinstance(data, Mapping):
            raise ValidationError("finding must be an object")
        try:
            source = Source(data.get("source"))
        except ValueError:
            raise ValidationError(f"invalid source: {data.get('source')!r}") from None
        fix_raw = data.get("fix")
        start = coerce_line(data.get("start_line"), "start_line")
        end = coerce_line(data.get("end_line", start), "end_line")
        return cls(
            id=coerce_text(data.get("id"), "id", 64, required=True),
            title=coerce_text(data.get("title"), "title", TITLE_MAX, required=True),
            category=coerce_category(data.get("category")),
            severity=coerce_severity(data.get("severity")),
            confidence=coerce_confidence(data.get("confidence")),
            source=source,
            file_path=coerce_text(data.get("file_path"), "file_path", 1024, required=True),
            start_line=start,
            end_line=end,
            code_excerpt=coerce_text(data.get("code_excerpt"), "code_excerpt", CODE_MAX),
            explanation=coerce_text(data.get("explanation"), "explanation"),
            impact=coerce_text(data.get("impact"), "impact"),
            conditions=coerce_text(data.get("conditions"), "conditions"),
            recommendation=coerce_text(data.get("recommendation"), "recommendation"),
            rule_id=coerce_text(data.get("rule_id"), "rule_id", 128) or None,
            fix=SuggestedFix.from_dict(fix_raw) if fix_raw else None,
            references=[str(x) for x in (data.get("references") or [])][:20],
            corroborated_by=[str(x) for x in (data.get("corroborated_by") or [])][:20],
            notes=[str(x) for x in (data.get("notes") or [])][:20],
        )


@dataclass
class SkippedFile:
    path: str
    reason: str
    kind: str = "file"  # "file" | "directory"


@dataclass
class FileRecord:
    path: str
    language: str
    support: str  # "ast" | "pattern" | "best-effort"
    lines: int
    encoding: str = "utf-8"
    analyzers: list[str] = field(default_factory=list)
    ai_chunks: int = 0
    sha256: str = ""  # SHA-256 of the file's bytes at scan time


@dataclass
class AIStatus:
    requested: bool = False
    provider: str = ""
    model: str = ""
    available: bool = False
    reason: str = ""
    chunks_total: int = 0
    chunks_ok: int = 0
    chunks_failed: int = 0
    findings_rejected: int = 0
    retries: int = 0

    def to_dict(self) -> dict[str, Any]:
        return dict(self.__dict__)


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class ScanResult:
    tool_version: str
    mode: str
    root_name: str
    started_at: str
    finished_at: str = ""
    findings: list[Finding] = field(default_factory=list)
    files: list[FileRecord] = field(default_factory=list)
    skipped: list[SkippedFile] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    ai: AIStatus = field(default_factory=AIStatus)
    duplicates_removed: int = 0
    complete: bool = False

    def counts(self) -> dict[str, int]:
        out = {s.value: 0 for s in SEVERITY_ORDER}
        for f in self.findings:
            out[f.severity.value] += 1
        return out

    def counts_by_category(self) -> dict[str, int]:
        out = {c.value: 0 for c in Category}
        for f in self.findings:
            out[f.category.value] += 1
        return out

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": {"name": "codeguard", "version": self.tool_version},
            "mode": self.mode,
            "root": self.root_name,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "complete": self.complete,
            "summary": {
                "files_scanned": len(self.files),
                "files_skipped": len(self.skipped),
                "total_findings": len(self.findings),
                "by_severity": self.counts(),
                "by_category": self.counts_by_category(),
                "duplicates_removed": self.duplicates_removed,
            },
            "ai": self.ai.to_dict(),
            "warnings": list(self.warnings),
            "files": [dict(f.__dict__) for f in self.files],
            "skipped": [dict(s.__dict__) for s in self.skipped],
            "findings": [f.to_dict() for f in self.findings],
        }
