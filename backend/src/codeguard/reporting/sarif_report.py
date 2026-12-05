"""SARIF 2.1.0 export (GitHub code scanning compatible)."""
from __future__ import annotations

import json

from ..core.models import ScanResult
from .formatter import redacted_dict

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note", "INFO": "note"}
_SECURITY_SEVERITY = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0", "INFO": "0.5"}


def to_sarif(result: ScanResult) -> str:
    data = redacted_dict(result)
    rules: dict[str, dict] = {}
    results = []
    for f in data["findings"]:
        rule_id = f["rule_id"] or f"ai/{f['category']}"
        rules.setdefault(rule_id, {
            "id": rule_id, "name": rule_id.replace("/", "-").replace(":", "-"),
            "shortDescription": {"text": f["title"] if f["rule_id"] else f"AI assessment: {f['category']}"},
            "properties": {"tags": [f["category"], f["source"], *f["references"]]},
        })
        message = f["title"] + ". " + f["explanation"] + (f" Recommendation: {f['recommendation']}" if f["recommendation"] else "")
        region = {"startLine": f["start_line"], "endLine": f["end_line"]}
        if f["code_excerpt"]:
            region["snippet"] = {"text": f["code_excerpt"]}
        results.append({
            "ruleId": rule_id, "level": _LEVEL[f["severity"]], "message": {"text": message},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file_path"], "uriBaseId": "%SRCROOT%"},
                                                "region": region}}],
            "partialFingerprints": {"codeguard/v1": f["id"]},
            "properties": {"severity": f["severity"], "confidence": f["confidence"], "category": f["category"],
                           "source": f["source"], "assessment": f["assessment"],
                           "security-severity": _SECURITY_SEVERITY[f["severity"]]},
        })
    sarif = {
        "$schema": SARIF_SCHEMA, "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "codeguard", "version": result.tool_version,
                                "rules": list(rules.values())}},
            "results": results,
            "invocations": [{"executionSuccessful": result.complete,
                             "toolExecutionNotifications": [{"level": "warning", "message": {"text": w}} for w in data["warnings"]]}],
        }],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)
