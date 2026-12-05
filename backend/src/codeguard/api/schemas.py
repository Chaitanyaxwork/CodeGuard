"""Pydantic v2 request/response schemas for the HTTP API.

DELIBERATELY no ``from __future__ import annotations`` here: FastAPI/Pydantic resolve annotations at import
time and every type below must be a real object. The field names of every response model are checked against
``contract.CONTRACT_KEYS`` by tests, so schemas, services and docs cannot drift apart.
"""
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class Out(BaseModel):
    """Base for response models."""
    model_config = ConfigDict(protected_namespaces=())


# ---- errors ----------------------------------------------------------------------------------
class ErrorDetail(Out):
    code: str
    message: str
    details: Dict[str, Any] = Field(default_factory=dict)
    request_id: str = ""


class ErrorResponse(Out):
    error: ErrorDetail


# ---- health / session / system -----------------------------------------------------------------
class HealthResponse(Out):
    status: str
    version: str
    api: str
    ready: bool


class SessionResponse(Out):
    token: str
    expires_at: str
    ttl_seconds: int
    header: str
    bootstrap_header: str


class OSInfo(Out):
    system: str
    release: str
    machine: str


class OllamaInfo(Out):
    installed: Optional[bool] = None
    service_running: bool
    version: Optional[str] = None
    host: str


class RuntimeInfo(Out):
    provider: str
    model: str
    model_available: bool
    problems: List[str] = Field(default_factory=list)
    setup_instructions: List[str] = Field(default_factory=list)


class GpuInfo(Out):
    name: str
    memory_total_mib: Optional[int] = None


class HardwareInfo(Out):
    cpu_count: Optional[int] = None
    cpu_model: Optional[str] = None
    memory_total_bytes: Optional[int] = None
    memory_available_bytes: Optional[int] = None
    gpus: List[GpuInfo] = Field(default_factory=list)
    gpu_detection: str


class SystemStatus(Out):
    python_version: str
    os: OSInfo
    codeguard_version: str
    api_version: str
    ollama: OllamaInfo
    runtime: RuntimeInfo
    hardware: HardwareInfo
    filesystem_safety: str


# ---- models ---------------------------------------------------------------------------------
class ModelOut(Out):
    id: str
    display_name: str
    provider: str
    size_bytes: Optional[int] = None
    parameter_size: Optional[str] = None
    quantization: Optional[str] = None
    available: bool
    selected: bool


class ModelsResponse(Out):
    provider: str
    provider_available: bool
    selected_model: str
    models: List[ModelOut]
    problems: List[str] = Field(default_factory=list)
    setup_instructions: List[str] = Field(default_factory=list)


# ---- scans ----------------------------------------------------------------------------------
class ScanCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, protected_namespaces=())
    target_path: str = Field(min_length=1, max_length=4096)
    mode: Literal["full", "git_diff", "git_staged"] = "full"
    ai_enabled: Optional[bool] = None
    model: Optional[str] = Field(default=None, max_length=128)
    exclude_patterns: List[str] = Field(default_factory=list, max_length=50)


class ScanCreated(Out):
    scan_id: str
    status: str
    message: str


class ScanProgress(Out):
    percent: Optional[float] = None
    completed_units: int
    total_units: int
    unit: str


class ScanOut(Out):
    scan_id: str
    status: str
    stage: str
    mode: str
    target_path: str
    ai_enabled: bool
    model: str
    provider: str
    progress: ScanProgress
    files_discovered: int
    files_scanned: int
    current_file: Optional[str] = None
    findings_count: int
    severity_counts: Dict[str, int]
    created_at: str
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    errors: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)
    exclude_patterns: List[str] = Field(default_factory=list)
    tool_version: str


class ScanList(Out):
    items: List[ScanOut]
    total: int
    limit: int
    offset: int


class HistoryCleared(Out):
    deleted: int


class EventsPoll(Out):
    events: List[Dict[str, Any]]
    last_seq: int
    status: str
    missed_events: bool


# ---- findings -------------------------------------------------------------------------------
class SuggestedPatch(Out):
    original_code: str
    replacement_code: str
    explanation: str = ""
    expected_benefit: str = ""
    compatibility_notes: str = ""


class FindingOut(Out):
    id: str
    scan_id: str
    title: str
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    category: str
    category_id: str
    source: Literal["static", "ai"]
    evidence_type: Literal["static_pattern", "static_dataflow", "ai_assessment"]
    language: str = ""
    file_path: str
    start_line: int
    end_line: int
    code_excerpt: str = ""
    confidence: float
    confidence_kind: Literal["rule_estimate", "model_self_report"]
    explanation: str = ""
    impact: str = ""
    conditions: str = ""
    recommendation: str = ""
    rule_id: Optional[str] = None
    references: List[str] = Field(default_factory=list)
    corroborated_by: List[str] = Field(default_factory=list)
    notes: List[str] = Field(default_factory=list)
    assessment: str = ""
    has_suggested_patch: bool
    suggested_patch: Optional[SuggestedPatch] = None


class ContextLine(Out):
    number: int
    text: str


class FindingContext(Out):
    source: Literal["live_file", "stored_excerpt"]
    start_line: int
    lines: List[ContextLine]
    stale: bool
    note: str = ""


class FindingDetail(FindingOut):
    context: FindingContext


class FindingPage(Out):
    items: List[FindingOut]
    total: int
    page: int
    page_size: int
    pages: int


# ---- fixes ----------------------------------------------------------------------------------
class FixPreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    scan_id: str = Field(min_length=1, max_length=64)
    finding_id: str = Field(min_length=1, max_length=200)


class FixValidation(Out):
    status: Literal["valid", "stale", "invalid"]
    reason: str = ""
    checked_at: str
    file_sha256: Optional[str] = None


class ExpectedImpact(Out):
    expected_benefit: str = ""
    compatibility_notes: str = ""
    lines_added: int
    lines_removed: int


class FixPreview(Out):
    plan_id: Optional[str] = None
    scan_id: str
    finding_id: str
    file_path: str
    language: str = ""
    original_code: str
    replacement_code: str
    unified_diff: str
    explanation: str = ""
    validation: FixValidation
    expected_impact: ExpectedImpact
    expires_at: Optional[str] = None


class FixApplyRequest(BaseModel):
    """``confirm`` is typed Any on purpose: the service enforces ``is True`` and answers with the stable
    ``confirmation_required`` error for anything else (strings, 1, null, missing)."""
    model_config = ConfigDict(extra="forbid")
    plan_id: str = Field(min_length=1, max_length=64)
    confirm: Any = None


class FixApplied(Out):
    applied: bool
    plan_id: str
    file_path: str
    verification: str
    rolled_back: bool
    backup_created: bool
    backup_location: Optional[str] = None
    notes: List[str] = Field(default_factory=list)
    message: str


# ---- settings -------------------------------------------------------------------------------
class SettingsOut(Out):
    model: str
    provider: str
    ai_enabled_default: bool
    num_ctx: int
    chunk_max_lines: int
    inference_timeout_s: int
    max_file_bytes: int
    exclude_patterns: List[str] = Field(default_factory=list)
    history_limit: int
    ollama_host: str
    allowed_roots: List[str]
    telemetry: bool
    supported_updates: List[str]
