"""Severity classification policy and cross-stage de-duplication."""
from __future__ import annotations

from difflib import SequenceMatcher

from .models import Finding, Severity, Source


def classify(f: Finding) -> Finding:
    """Apply the severity policy.

    Static findings keep their rule severity. AI findings carry an *uncalibrated* self-reported
    confidence, so severity is capped: a model that is unsure may not raise a loud alarm.
    """
    if f.source is not Source.AI:
        return f
    original = f.severity
    if f.confidence < 0.35:
        f.severity = f.severity.capped_at(Severity.LOW)
    elif f.confidence < 0.6:
        f.severity = f.severity.capped_at(Severity.MEDIUM)
    elif f.severity is Severity.CRITICAL and f.confidence < 0.8:
        f.severity = Severity.HIGH
    if f.severity is not original:
        f.notes.append(f"Severity lowered from {original.value} because model confidence is {f.confidence:.2f}.")
    return f


def _similar(a: str, b: str) -> float:
    return SequenceMatcher(None, a.lower(), b.lower()).ratio()


def _is_duplicate(a: Finding, b: Finding) -> bool:
    if not a.overlaps(b) or a.category is not b.category:
        return False
    if a.source is Source.AI and b.source is Source.AI:
        return _similar(a.title, b.title) >= 0.55
    if a.source is not b.source:  # static vs AI
        ai = a if a.source is Source.AI else b
        return (ai.end_line - ai.start_line) <= 4 or _similar(a.title, b.title) >= 0.5
    return a.start_line == b.start_line or _similar(a.title, b.title) >= 0.5  # static vs static


def dedupe(findings: list[Finding]) -> tuple[list[Finding], int]:
    """Merge duplicates. Static findings win over AI ones; ties go to the more severe/confident finding.

    Returns (kept, number_removed). The surviving finding records who else reported it.
    """
    ordered = sorted(findings, key=lambda f: (f.source is Source.AI, f.severity.rank, -f.confidence,
                                              f.file_path, f.start_line))
    kept: list[Finding] = []
    removed = 0
    for f in ordered:
        match = next((k for k in kept if _is_duplicate(k, f)), None)
        if match is None:
            kept.append(f)
            continue
        removed += 1
        tag = f.rule_id or ("ai" if f.source is Source.AI else "static")
        if tag not in match.corroborated_by and tag != match.rule_id:
            match.corroborated_by.append(tag)
        if f.source is Source.AI and match.source is Source.STATIC:
            match.notes.append(f"AI assessment also flagged this: {f.title}")
        if match.fix is None and f.fix is not None:
            match.fix = f.fix
    return kept, removed


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (f.severity.rank, f.file_path, f.start_line, -f.confidence))
