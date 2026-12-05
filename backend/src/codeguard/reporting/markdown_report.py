from __future__ import annotations

from ..core.models import SEVERITY_ORDER, ScanResult
from .formatter import _ai_line, redacted_dict, skipped_summary


def _esc(text: str) -> str:
    return text.replace("|", "\\|").replace("\r", "")


def _fence(code: str) -> str:
    ticks = "```"
    while ticks in code:
        ticks += "`"
    return f"{ticks}\n{code}\n{ticks}"


def to_markdown(result: ScanResult) -> str:
    data = redacted_dict(result)
    c = result.counts()
    out = [f"# CodeGuard report — `{result.root_name}`", "",
           f"*Generated {result.finished_at} by CodeGuard {result.tool_version} ({result.mode} scan). "
           "All analysis ran locally; secrets are redacted in this report.*", "",
           "> **Reading this report:** *static* findings are pattern matches that flag risky constructs; "
           "*AI* findings are unverified model assessments. Neither proves exploitability — review before acting.", "",
           "## Summary", "", "| Severity | Count |", "|---|---|"]
    out += [f"| {s.value} | {c[s.value]} |" for s in SEVERITY_ORDER]
    out += ["", f"- Files scanned: **{len(result.files)}**, skipped: **{len(result.skipped)}**",
            f"- Duplicate findings merged: {result.duplicates_removed}", f"- AI analysis: {_esc(_ai_line(result))}", ""]
    if data["warnings"]:
        out += ["## Warnings", ""] + [f"- {_esc(w)}" for w in data["warnings"]] + [""]
    out += ["## Findings", ""]
    if not data["findings"]:
        out += ["No findings were reported within the analysed scope. This is not a guarantee that the code is secure.", ""]
    for f in data["findings"]:
        loc = f"{f['file_path']}:{f['start_line']}" + (f"-{f['end_line']}" if f["end_line"] != f["start_line"] else "")
        out += [f"### [{f['severity']}] {_esc(f['title'])}", "",
                f"- **Location:** `{loc}`", f"- **Category:** {f['category']}  |  **Confidence:** {f['confidence']:.2f}  |  "
                f"**Source:** {f['source']}" + (f"  |  **Rule:** `{f['rule_id']}`" if f["rule_id"] else ""),
                f"- **Assessment:** {f['assessment']}"]
        if f["references"]:
            out.append(f"- **References:** {', '.join(f['references'])}")
        out += ["", f["explanation"], ""]
        if f["impact"]:
            out += [f"**Impact:** {f['impact']}", ""]
        if f["conditions"]:
            out += [f"**Conditions:** {f['conditions']}", ""]
        if f["recommendation"]:
            out += [f"**Recommendation:** {f['recommendation']}", ""]
        if f["code_excerpt"]:
            out += [_fence(f["code_excerpt"]), ""]
        if f["fix"]:
            fx = f["fix"]
            out += ["**Suggested change:**", "", "Original:", _fence(fx["original_code"]), "Replacement:",
                    _fence(fx["replacement_code"]), ""]
            for label, key in (("Why", "explanation"), ("Expected benefit", "expected_benefit"), ("Compatibility", "compatibility_notes")):
                if fx[key]:
                    out.append(f"- {label}: {fx[key]}")
            out.append("")
        for n in f["notes"]:
            out.append(f"> Note: {n}")
        out.append("")
    out += ["## Skipped files", ""]
    skipped = skipped_summary(result)
    out += [f"- **{n}** × {_esc(reason)} (e.g. {', '.join('`'+p+'`' for p in ex[:3])})" for reason, n, ex in skipped] or ["None."]
    return "\n".join(out) + "\n"
