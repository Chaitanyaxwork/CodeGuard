"""Shared presentation helpers: redaction of exports, grouping, filtering, plain-text rendering."""
from __future__ import annotations

from collections import Counter
from typing import Any, Iterable, Optional

from ..core.models import SEVERITY_ORDER, Finding, ScanResult, Severity
from ..core.redaction import redact

SEVERITY_COLORS = {"CRITICAL": "bold white on red", "HIGH": "red", "MEDIUM": "yellow", "LOW": "cyan", "INFO": "dim"}
SORT_KEYS = {
    "severity": lambda f: (f.severity.rank, f.file_path, f.start_line),
    "file": lambda f: (f.file_path, f.start_line, f.severity.rank),
    "confidence": lambda f: (-f.confidence, f.severity.rank),
    "category": lambda f: (f.category.value, f.severity.rank, f.file_path),
}


def redacted_dict(result: ScanResult) -> dict[str, Any]:
    """to_dict() with every free-text field passed through the secret redactor."""
    data = result.to_dict()
    for f in data["findings"]:
        for key in ("title", "code_excerpt", "explanation", "impact", "conditions", "recommendation"):
            f[key] = redact(f[key] or "")
        f["notes"] = [redact(n) for n in f["notes"]]
        if f["fix"]:
            f["fix"] = {k: redact(v) for k, v in f["fix"].items()}
    data["warnings"] = [redact(w) for w in data["warnings"]]
    data["ai"]["reason"] = redact(data["ai"]["reason"])
    return data


def skipped_summary(result: ScanResult) -> list[tuple[str, int, list[str]]]:
    """Group skipped files by reason: [(reason, count, up to 5 example paths)]."""
    groups: dict[str, list[str]] = {}
    for s in result.skipped:
        groups.setdefault(s.reason, []).append(s.path)
    return sorted(((r, len(p), p[:5]) for r, p in groups.items()), key=lambda t: -t[1])


def filter_findings(findings: Iterable[Finding], *, severities: Optional[set[str]] = None,
                    categories: Optional[set[str]] = None, files: Optional[set[str]] = None,
                    sources: Optional[set[str]] = None, sort: str = "severity") -> list[Finding]:
    out = [f for f in findings
           if (not severities or f.severity.value in severities)
           and (not categories or f.category.value in categories)
           and (not files or f.file_path in files)
           and (not sources or f.source.value in sources)]
    return sorted(out, key=SORT_KEYS.get(sort, SORT_KEYS["severity"]))


def meets_threshold(result: ScanResult, threshold: Severity) -> bool:
    return any(f.severity.rank <= threshold.rank for f in result.findings)


def render_text(result: ScanResult, *, max_findings: int = 200) -> str:
    """Plain-text report (used when Rich is unavailable, and by tests)."""
    c = result.counts()
    lines = [
        f"CodeGuard {result.tool_version} — {result.mode} scan of '{result.root_name}'",
        f"Files scanned: {len(result.files)}   skipped: {len(result.skipped)}   findings: {len(result.findings)}"
        f"   (duplicates merged: {result.duplicates_removed})",
        "Severity: " + "  ".join(f"{s.value}={c[s.value]}" for s in SEVERITY_ORDER),
        f"AI analysis: {_ai_line(result)}",
    ]
    for w in result.warnings:
        lines.append(f"WARNING: {redact(w)}")
    lines.append("")
    for f in result.findings[:max_findings]:
        tag = "AI assessment" if f.is_ai_assessment else "static"
        lines.append(f"[{f.severity.value}] {redact(f.title)}  ({tag}, confidence {f.confidence:.2f})")
        lines.append(f"    {f.file_path}:{f.start_line}" + (f"-{f.end_line}" if f.end_line != f.start_line else ""))
        lines.append(f"    {redact(f.explanation)}")
        if f.recommendation:
            lines.append(f"    Fix: {redact(f.recommendation)}")
        lines.append("")
    if len(result.findings) > max_findings:
        lines.append(f"... {len(result.findings) - max_findings} more findings (use --format json/markdown for the full list)")
    for reason, n, ex in skipped_summary(result):
        lines.append(f"Skipped {n}: {reason}  e.g. {', '.join(ex[:3])}")
    return "\n".join(lines)


def _ai_line(result: ScanResult) -> str:
    ai = result.ai
    if not ai.requested:
        return f"not run ({ai.reason or 'disabled'})"
    if not ai.available and ai.chunks_ok == 0:
        return "UNAVAILABLE — " + (ai.reason or "unknown reason")[:200]
    return (f"{ai.provider}/{ai.model}: {ai.chunks_ok}/{ai.chunks_total} chunks ok, {ai.chunks_failed} failed, "
            f"{ai.findings_rejected} malformed finding(s) rejected")


def counts_by_file(result: ScanResult) -> list[tuple[str, int]]:
    return Counter(f.file_path for f in result.findings).most_common()
