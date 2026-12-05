"""Optional Bandit integration (Python security linter). Used only if Bandit is installed.

Bandit parses files into an AST; it does not execute them. Results are normalised into Findings
and de-duplicated against CodeGuard's own rules by the orchestrator.
"""
from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterable, Mapping

from ..core.models import Category, Finding, Severity, Source, make_finding_id
from ..core.redaction import redact

_SEV = {"HIGH": Severity.HIGH, "MEDIUM": Severity.MEDIUM, "LOW": Severity.LOW}
_CONF = {"HIGH": 0.8, "MEDIUM": 0.6, "LOW": 0.4}


def bandit_available() -> bool:
    return importlib.util.find_spec("bandit") is not None


def normalize_bandit_results(payload: Mapping[str, Any], root: Path) -> list[Finding]:
    """Convert Bandit's JSON output into Findings with paths relative to ``root``."""
    out: list[Finding] = []
    root = root.resolve()
    for r in payload.get("results", []) or []:
        try:
            rel = Path(r["filename"]).resolve().relative_to(root).as_posix()
        except (KeyError, ValueError):
            continue
        line = int(r.get("line_number") or 1)
        rng = r.get("line_range") or [line]
        start, end = max(1, min(rng)), max(1, max(rng))
        test_id = str(r.get("test_id", "B000"))
        cwe = r.get("issue_cwe") or {}
        sev = str(r.get("issue_severity", "LOW")).upper()
        conf = str(r.get("issue_confidence", "LOW")).upper()
        out.append(Finding(
            id=make_finding_id(rel, f"bandit:{test_id}", start, "security"),
            title=f"{r.get('test_name', test_id).replace('_', ' ')} ({test_id})",
            category=Category.SECURITY,
            severity=_SEV.get(sev, Severity.LOW),
            confidence=_CONF.get(conf, 0.4),
            source=Source.STATIC,
            file_path=rel, start_line=start, end_line=end,
            code_excerpt=redact(str(r.get("code", "")).strip())[:2000],
            explanation=str(r.get("issue_text", "")) + " Reported by Bandit (static pattern match, not proof of exploitability).",
            impact="See the Bandit documentation for this test.",
            recommendation=str(r.get("more_info", "")) or "Review the flagged construct.",
            rule_id=f"bandit:{test_id}",
            references=[f"CWE-{cwe['id']}"] if isinstance(cwe, Mapping) and cwe.get("id") else [],
        ))
    return out


def run_bandit(files: Iterable[Path], root: Path, timeout: int = 120) -> list[Finding]:
    paths = [str(p) for p in files]
    if not paths or not bandit_available():
        return []
    proc = subprocess.run([sys.executable, "-m", "bandit", "-f", "json", "-q", *paths],
                          capture_output=True, text=True, timeout=timeout, check=False)
    if not proc.stdout.strip():
        return []
    return normalize_bandit_results(json.loads(proc.stdout), root)
