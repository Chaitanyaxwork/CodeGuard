"""The API contract: constants shared by services, middleware and the FastAPI layer (stdlib only).

``CONTRACT_KEYS`` lists the exact keys of every response object. Service tests verify real outputs against
it; tests that run when Pydantic is installed verify the Pydantic models against the same table, so the
documented contract, the services and the schemas cannot drift apart silently.
"""
from __future__ import annotations

API_VERSION = "v1"
API_PREFIX = "/api/v1"

SCAN_STATES = ("queued", "initializing", "scanning", "analyzing", "generating_findings", "completed", "failed", "cancelled")
TERMINAL_STATES = frozenset({"completed", "failed", "cancelled"})
SCAN_MODES = ("full", "git_diff", "git_staged")
MODE_TO_ENGINE = {"full": "path", "git_diff": "diff", "git_staged": "staged"}
ENGINE_TO_MODE = {v: k for k, v in MODE_TO_ENGINE.items()}

CATEGORY_LABELS = {"bug": "Bug", "security": "Security", "performance": "Performance",
                   "maintainability": "Maintainability", "edge_case": "Edge Case"}
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SOURCES = ("static", "ai")
REPORT_FORMATS = ("json", "markdown", "sarif")

#: What `confidence` means (also in docs/API.md).
CONFIDENCE_KINDS = {
    "static": "rule_estimate",       # the rule author's estimate that a flagged construct is a real problem; heuristic, not calibrated
    "ai": "model_self_report",       # the local model's own number; NOT calibrated and NOT a probability of being correct
}
#: What kind of evidence supports a finding. Findings are NEVER "confirmed vulnerabilities".
EVIDENCE_TYPES = ("static_pattern", "static_dataflow", "ai_assessment")

SSE_EVENT_TYPES = ("scan.started", "scan.files_discovered", "scan.static_progress", "scan.ai_progress", "scan.stage",
                   "scan.findings_generated", "scan.completed", "scan.failed", "scan.cancelled", "scan.snapshot")

CONTRACT_KEYS: dict[str, frozenset[str]] = {
    "health": frozenset({"status", "version", "api", "ready"}),
    "session": frozenset({"token", "expires_at", "ttl_seconds", "header", "bootstrap_header"}),
    "system_status": frozenset({"python_version", "os", "codeguard_version", "api_version", "ollama", "runtime", "hardware",
                                "filesystem_safety"}),
    "model": frozenset({"id", "display_name", "provider", "size_bytes", "parameter_size", "quantization", "available", "selected"}),
    "models": frozenset({"provider", "provider_available", "selected_model", "models", "problems", "setup_instructions"}),
    "scan_created": frozenset({"scan_id", "status", "message"}),
    "scan": frozenset({"scan_id", "status", "stage", "mode", "target_path", "ai_enabled", "model", "provider", "progress",
                       "files_discovered", "files_scanned", "current_file", "findings_count", "severity_counts", "created_at",
                       "started_at", "completed_at", "errors", "warnings", "exclude_patterns", "tool_version"}),
    "scan_list": frozenset({"items", "total", "limit", "offset"}),
    "finding": frozenset({"id", "scan_id", "title", "severity", "category", "category_id", "source", "evidence_type", "language",
                          "file_path", "start_line", "end_line", "code_excerpt", "confidence", "confidence_kind", "explanation",
                          "impact", "conditions", "recommendation", "rule_id", "references", "corroborated_by", "notes",
                          "assessment", "has_suggested_patch", "suggested_patch"}),
    "finding_detail": frozenset({"id", "scan_id", "title", "severity", "category", "category_id", "source", "evidence_type",
                                 "language", "file_path", "start_line", "end_line", "code_excerpt", "confidence", "confidence_kind",
                                 "explanation", "impact", "conditions", "recommendation", "rule_id", "references", "corroborated_by",
                                 "notes", "assessment", "has_suggested_patch", "suggested_patch", "context"}),
    "finding_page": frozenset({"items", "total", "page", "page_size", "pages"}),
    "fix_preview": frozenset({"plan_id", "scan_id", "finding_id", "file_path", "language", "original_code", "replacement_code",
                              "unified_diff", "explanation", "validation", "expected_impact", "expires_at"}),
    "fix_applied": frozenset({"applied", "plan_id", "file_path", "verification", "rolled_back", "backup_created", "backup_location",
                              "notes", "message"}),
    "settings": frozenset({"model", "provider", "ai_enabled_default", "num_ctx", "chunk_max_lines", "inference_timeout_s",
                           "max_file_bytes", "exclude_patterns", "history_limit", "ollama_host", "allowed_roots", "telemetry",
                           "supported_updates"}),
    "history_cleared": frozenset({"deleted"}),
    "error": frozenset({"error"}),
}
