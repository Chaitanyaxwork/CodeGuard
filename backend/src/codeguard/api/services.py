"""The API's business logic. Framework-independent: services take/return plain dicts and raise ApiError.

The web layer (FastAPI) is a thin adapter over these classes, so the behaviour is fully testable with only
the standard library, and the CLI and the API share the same engine (Orchestrator, patching, reporting).
"""
from __future__ import annotations

import dataclasses
import logging
import math
import os
import platform
import re
import secrets
import shutil
import subprocess
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

from .. import __version__
from ..core.config import Config
from ..core.exceptions import ConfigError, FileReadError, GitError, PatchError
from ..core.models import (AIStatus, FileRecord, Finding, ScanResult, SkippedFile, utcnow_iso)
from ..core.orchestrator import Orchestrator
from ..core.pathsafety import safety_mode, vet_user_path
from ..core.patching import _split_rel, apply_fix, plan_fix
from ..core.redaction import redact
from ..llm.model_manager import ModelManager, detect_ram_gb
from ..reporting import export
from ..scanner.file_discovery import read_source
from ..scanner.git_analyzer import find_repo_root
from ..storage import Database, ScanRepository
from .contract import (API_VERSION, CATEGORY_LABELS, CONFIDENCE_KINDS, REPORT_FORMATS, SCAN_MODES, SEVERITIES, SOURCES,
                       TERMINAL_STATES)
from .errors import ApiError, conflict, invalid, not_found
from .job_manager import JobManager, ScanJob, assign_local_ids
from .security import TokenStore
from .settings import ApiSettings

log = logging.getLogger("codeguard.api")
_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$")
_CATEGORY_ALIASES = {"edge case": "edge_case", "edge-case": "edge_case", "edgecase": "edge_case"}
_FINDING_SEP = "~"


# ------------------------------------------------------------------------------------------ views
def _zero_counts(counts: dict[str, int]) -> dict[str, int]:
    return {s: int(counts.get(s, 0)) for s in SEVERITIES}


def scan_view(s: dict[str, Any]) -> dict[str, Any]:
    """Contract 'scan' object from a live job snapshot or a stored row. Progress is real completed work only."""
    total, done, status = int(s["files_discovered"]), int(s["files_scanned"]), s["status"]
    if status == "completed":
        percent: Optional[float] = 100.0
    elif total > 0 and done >= total and status not in TERMINAL_STATES:
        # Per-file work is finished, but batch analysis/persistence is still pending.
        # Keep the real counts and show indeterminate progress instead of inventing 99%.
        percent = None
    elif total > 0:
        percent = round(min(done / total, 1.0) * 100, 1)
    else:
        percent = None  # unknown — never invented
    return {"scan_id": s["id"], "status": status, "stage": s.get("stage") or status, "mode": s["mode"],
            "target_path": s["target_path"], "ai_enabled": bool(s["ai_enabled"]), "model": s.get("model", ""),
            "provider": s.get("provider", ""),
            "progress": {"percent": percent, "completed_units": done, "total_units": total, "unit": "files"},
            "files_discovered": total, "files_scanned": done, "current_file": s.get("current_file"),
            "findings_count": int(s["findings_count"]), "severity_counts": _zero_counts(s.get("severity_counts") or {}),
            "created_at": s["created_at"], "started_at": s.get("started_at"), "completed_at": s.get("completed_at"),
            "errors": list(s.get("errors") or []), "warnings": list(s.get("warnings") or []),
            "exclude_patterns": list(s.get("exclude_patterns") or []), "tool_version": s.get("tool_version") or __version__}


def evidence_type(data: dict[str, Any]) -> str:
    if data["source"] == "ai":
        return "ai_assessment"
    return "static_dataflow" if str(data.get("rule_id") or "").startswith("PY-SEC-TAINT") else "static_pattern"


def finding_view(scan_id: str, local_id: str, data: dict[str, Any], language: str, has_patch: bool,
                 patch: Optional[dict[str, str]] = None) -> dict[str, Any]:
    """Contract 'finding' object. Never claims confirmation: findings are potential issues with stated evidence."""
    return {"id": f"{scan_id}{_FINDING_SEP}{local_id}", "scan_id": scan_id, "title": data["title"],
            "severity": data["severity"], "category": CATEGORY_LABELS[data["category"]], "category_id": data["category"],
            "source": data["source"], "evidence_type": evidence_type(data), "language": language or "",
            "file_path": data["file_path"], "start_line": data["start_line"], "end_line": data["end_line"],
            "code_excerpt": data.get("code_excerpt", ""), "confidence": data["confidence"],
            "confidence_kind": CONFIDENCE_KINDS[data["source"]], "explanation": data.get("explanation", ""),
            "impact": data.get("impact", ""), "conditions": data.get("conditions", ""),
            "recommendation": data.get("recommendation", ""), "rule_id": data.get("rule_id"),
            "references": list(data.get("references") or []), "corroborated_by": list(data.get("corroborated_by") or []),
            "notes": list(data.get("notes") or []), "assessment": data.get("assessment", ""),
            "has_suggested_patch": bool(has_patch), "suggested_patch": patch}


def _patch_dict(fix: Any) -> dict[str, str]:
    return {"original_code": fix.original_code, "replacement_code": fix.replacement_code, "explanation": fix.explanation,
            "expected_benefit": fix.expected_benefit, "compatibility_notes": fix.compatibility_notes}


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------ container
class Services:
    """Wires storage, jobs and the sub-services together. One per backend process."""

    def __init__(self, settings: ApiSettings, base_config: Optional[Config] = None,
                 orchestrator_factory: Optional[Callable[..., Orchestrator]] = None):
        self.settings = settings
        self.base_config = (base_config or Config.load()).validate()
        self.db = Database(settings.db_path)
        self.db.initialize()
        self.repo = ScanRepository(self.db)
        self.tokens = TokenStore(settings.token_ttl_s)
        self.jobs = JobManager(self.repo, settings, orchestrator_factory=orchestrator_factory)
        self.history_limit = int(self.repo.get_settings().get("history_limit", 100))
        self.jobs.history_limit = self.history_limit
        self.system = SystemService(self)
        self.models = ModelsService(self)
        self.scans = ScanService(self)
        self.fixes = FixService(self)
        self.reports = ReportService(self)
        self.app_settings = SettingsService(self)
        self.started = False

    def effective_config(self) -> Config:
        """Base config + user-adjustable settings stored in the database. Returns a private copy."""
        cfg = dataclasses.replace(self.base_config, exclude_dirs=list(self.base_config.exclude_dirs),
                                  exclude_globs=list(self.base_config.exclude_globs))
        saved = self.repo.get_settings()
        for key in ("model", "num_ctx", "chunk_max_lines", "inference_timeout_s", "max_file_bytes"):
            if key in saved:
                setattr(cfg, key, saved[key])
        cfg.exclude_globs = [*cfg.exclude_globs, *saved.get("exclude_patterns", [])]
        return cfg.validate()

    def start(self) -> None:
        self.jobs.start()
        self.started = True

    def stop(self) -> None:
        self.started = False
        self.jobs.shutdown()

    def health(self) -> dict[str, Any]:
        ready = False
        try:
            self.repo.list_scans(1, 0)
            ready = self.started
        except Exception:  # noqa: BLE001
            ready = False
        return {"status": "ok" if ready else "starting", "version": __version__, "api": API_VERSION, "ready": ready}

    def bootstrap_session(self) -> dict[str, Any]:
        t = self.tokens.issue()
        return {"token": t.value, "expires_at": _iso(t.expires_at), "ttl_seconds": t.ttl_seconds,
                "header": "X-CodeGuard-Token", "bootstrap_header": "X-CodeGuard-Client"}


# ------------------------------------------------------------------------------------------ system / models
class SystemService:
    def __init__(self, svc: Services):
        self.svc = svc
        self._hw_cache: tuple[float, dict[str, Any]] = (0.0, {})

    def _hardware(self) -> dict[str, Any]:
        now = time.monotonic()
        if now - self._hw_cache[0] < 30 and self._hw_cache[1]:
            return self._hw_cache[1]
        cpu_model = None
        avail = None
        try:
            for line in Path("/proc/cpuinfo").read_text(errors="replace").splitlines():
                if line.lower().startswith("model name"):
                    cpu_model = line.split(":", 1)[1].strip()
                    break
        except OSError:
            pass
        try:
            for line in Path("/proc/meminfo").read_text().splitlines():
                if line.startswith("MemAvailable:"):
                    avail = int(line.split()[1]) * 1024
                    break
        except (OSError, ValueError):
            pass
        ram = detect_ram_gb()
        gpus: list[dict[str, Any]] = []
        method = "not_detected"
        smi = shutil.which("nvidia-smi")
        if smi:
            try:
                out = subprocess.run([smi, "--query-gpu=name,memory.total", "--format=csv,noheader,nounits"],
                                     capture_output=True, text=True, timeout=3, check=False)
                for line in out.stdout.strip().splitlines():
                    name, _, mem = line.partition(",")
                    if name.strip():
                        gpus.append({"name": name.strip(), "memory_total_mib": int(mem) if mem.strip().isdigit() else None})
                if gpus:
                    method = "nvidia-smi"
            except (OSError, subprocess.TimeoutExpired):
                pass
        hw = {"cpu_count": os.cpu_count(), "cpu_model": cpu_model,
              "memory_total_bytes": int(ram * 1024 ** 3) if ram else None, "memory_available_bytes": avail,
              "gpus": gpus, "gpu_detection": method}
        self._hw_cache = (now, hw)
        return hw

    def status(self) -> dict[str, Any]:
        cfg = self.svc.effective_config()
        st = ModelManager(cfg).status()
        return {"python_version": platform.python_version(),
                "os": {"system": platform.system(), "release": platform.release(), "machine": platform.machine()},
                "codeguard_version": __version__, "api_version": API_VERSION,
                "ollama": {"installed": st.binary_found, "service_running": st.service_running, "version": st.version,
                           "host": st.host},
                "runtime": {"provider": cfg.provider, "model": cfg.model, "model_available": st.selected_available,
                            "problems": st.problems, "setup_instructions": st.instructions},
                "hardware": self._hardware(), "filesystem_safety": safety_mode()}


class ModelsService:
    def __init__(self, svc: Services):
        self.svc = svc

    def list(self) -> dict[str, Any]:
        cfg = self.svc.effective_config()
        st = ModelManager(cfg).status()
        models = []
        for m in st.models:
            display = m.name if not m.parameter_size else f"{m.name.split(':')[0]} ({m.parameter_size})"
            models.append({"id": m.name, "display_name": display, "provider": st.provider, "size_bytes": m.size_bytes,
                           "parameter_size": m.parameter_size, "quantization": m.quantization, "available": True,
                           "selected": m.name == cfg.model})
        if not any(m["id"] == cfg.model for m in models):  # the selected model is not installed: say so, never pretend
            models.append({"id": cfg.model, "display_name": cfg.model, "provider": st.provider, "size_bytes": None,
                           "parameter_size": None, "quantization": None, "available": False, "selected": True})
        return {"provider": st.provider, "provider_available": st.service_running, "selected_model": cfg.model,
                "models": models, "problems": st.problems, "setup_instructions": st.instructions}


# ------------------------------------------------------------------------------------------ scans
@dataclass
class ScanFilters:
    severities: tuple[str, ...] = ()
    categories: tuple[str, ...] = ()
    sources: tuple[str, ...] = ()
    file: Optional[str] = None
    min_confidence: Optional[float] = None
    max_confidence: Optional[float] = None
    search: Optional[str] = None
    page: int = 1
    page_size: int = 50
    language: Optional[str] = None
    sort: str = "severity"


class ScanService:
    def __init__(self, svc: Services):
        self.svc = svc

    # ---- validation ----------------------------------------------------------------------
    def _parse_request(self, payload: Any) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise ApiError(422, "validation_error", "Request body must be a JSON object.")
        unknown = set(payload) - {"target_path", "mode", "ai_enabled", "model", "exclude_patterns"}
        if unknown:
            raise ApiError(422, "validation_error", f"Unknown field(s): {', '.join(sorted(unknown))}.", {"fields": sorted(unknown)})
        target = payload.get("target_path")
        if not isinstance(target, str) or not target.strip() or len(target) > 4096 or "\x00" in target:
            raise invalid("target_path", "a non-empty path string (max 4096 characters) is required")
        mode = payload.get("mode", "full")
        if mode not in SCAN_MODES:
            raise invalid("mode", f"must be one of {', '.join(SCAN_MODES)}")
        default_ai = bool(self.svc.repo.get_settings().get("ai_enabled_default", True))
        ai = payload.get("ai_enabled", default_ai)
        if not isinstance(ai, bool):
            raise invalid("ai_enabled", "must be true or false")
        model = payload.get("model")
        if model is not None and (not isinstance(model, str) or not _MODEL_RE.match(model)):
            raise invalid("model", "must be a model name such as 'qwen2.5-coder:3b'")
        patterns = payload.get("exclude_patterns", [])
        if (not isinstance(patterns, list) or len(patterns) > 50
                or any(not isinstance(p, str) or not p.strip() or len(p) > 200 or "\x00" in p for p in patterns)):
            raise invalid("exclude_patterns", "must be a list of up to 50 non-empty glob strings (max 200 characters each)")
        return {"target_path": target.strip(), "mode": mode, "ai_enabled": ai, "model": model, "exclude_patterns": patterns}

    def _authorize_target(self, raw: str, mode: str) -> Path:
        """The path must be absolute, symlink-free, exist, and lie inside an authorised root (also the git root)."""
        expanded = os.path.expanduser(raw)
        if not os.path.isabs(expanded):
            raise invalid("target_path", "must be an absolute path")
        v = vet_user_path(expanded)
        if v.link is not None:
            raise ApiError(422, "symlink_not_allowed", f"The path passes through a symlink ('{v.link}'); symlinks are never "
                           "followed. Use the real path.", {"field": "target_path"})
        if not v.ok or v.path is None:
            raise ApiError(404, "target_not_found", "The target path does not exist or is not accessible.", {"field": "target_path"})
        allowed = self.svc.settings
        if not allowed.path_allowed(v.path):
            raise ApiError(403, "target_not_authorized", "The target is outside the scan roots authorised when the backend "
                           "was started (see `codeguard serve --allow-root`).", {"field": "target_path"})
        if mode != "full":
            try:
                repo_root = find_repo_root(v.path)
            except GitError as exc:
                raise ApiError(422, "not_a_git_repository", f"Git modes need a git repository: {exc}", {"field": "target_path"}) from exc
            if not allowed.path_allowed(repo_root):
                raise ApiError(403, "target_not_authorized", "The repository root is outside the authorised scan roots.")
        return v.path

    def _check_ai(self, cfg: Config, model: str) -> None:
        st = ModelManager(cfg).status(model)
        if not st.service_running:
            raise ApiError(422, "ai_unavailable", "AI analysis was requested but the local model runtime is not reachable. "
                           "Start it, or run the scan with ai_enabled=false. CodeGuard never switches to a cloud service.",
                           {"setup_instructions": st.instructions})
        if not st.selected_available:
            raise ApiError(422, "model_not_installed", f"Model '{model}' is not installed locally. CodeGuard never downloads "
                           "models for you.", {"setup_instructions": st.instructions, "problems": st.problems})

    # ---- commands -------------------------------------------------------------------------
    def create(self, payload: Any) -> dict[str, Any]:
        spec = self._parse_request(payload)
        target = self._authorize_target(spec["target_path"], spec["mode"])
        cfg = self.svc.effective_config()
        model = spec["model"] or cfg.model
        cfg.model = model
        cfg.exclude_globs = [*cfg.exclude_globs, *spec["exclude_patterns"]]
        try:
            cfg.validate()
        except ConfigError as exc:
            raise ApiError(422, "validation_error", str(exc)) from exc
        if spec["ai_enabled"]:
            self._check_ai(cfg, model)
        dup = self.svc.jobs.active_for(target, spec["mode"])
        if dup is not None:
            raise conflict("scan_already_running", "A scan of this target and mode is already queued or running.", scan_id=dup.scan_id)
        job = ScanJob(scan_id="sc_" + secrets.token_hex(8), target=target, mode=spec["mode"], ai_enabled=spec["ai_enabled"],
                      model=model if spec["ai_enabled"] else "", exclude_patterns=spec["exclude_patterns"], config=cfg)
        self.svc.jobs.submit(job)
        return {"scan_id": job.scan_id, "status": "queued", "message": "Scan successfully queued"}

    def cancel(self, scan_id: str) -> dict[str, Any]:
        self.svc.jobs.cancel(scan_id)
        return self.get(scan_id)

    def delete(self, scan_id: str) -> None:
        job = self.svc.jobs.get(scan_id)
        if job is not None and job.status not in TERMINAL_STATES:
            raise conflict("scan_running", "Cancel the scan before deleting it.", status=job.status)
        if not self.svc.repo.delete_scan(scan_id):
            raise not_found("scan", scan_id)
        self.svc.jobs.forget(scan_id)

    def clear_history(self) -> dict[str, int]:
        deleted = self.svc.repo.clear_history(keep_ids=self.svc.jobs.active_ids())
        for sid in list(self.svc.jobs._jobs):  # noqa: SLF001 — forget finished in-memory jobs too
            j = self.svc.jobs.get(sid)
            if j is not None and j.status in TERMINAL_STATES:
                self.svc.jobs.forget(sid)
        return {"deleted": deleted}

    # ---- queries ----------------------------------------------------------------------------
    def _snapshot(self, scan_id: str) -> dict[str, Any]:
        job = self.svc.jobs.get(scan_id)
        if job is not None:
            return job.snapshot()
        row = self.svc.repo.get_scan(scan_id)
        if row is None:
            raise not_found("scan", scan_id)
        return row

    def get(self, scan_id: str) -> dict[str, Any]:
        return scan_view(self._snapshot(scan_id))

    def list(self, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        if not 1 <= limit <= 200:
            raise invalid("limit", "must be between 1 and 200")
        if offset < 0:
            raise invalid("offset", "must be 0 or greater")
        rows, total = self.svc.repo.list_scans(limit, offset)
        items = []
        for r in rows:
            job = self.svc.jobs.get(r["id"])
            items.append(scan_view(job.snapshot() if job is not None else r))
        return {"items": items, "total": total, "limit": limit, "offset": offset}

    @staticmethod
    def parse_filters(severity: list[str], category: list[str], source: list[str], file: Optional[str],
                      min_confidence: Optional[float], max_confidence: Optional[float], search: Optional[str],
                      page: int, page_size: int, language: Optional[str] = None, sort: str = "severity") -> ScanFilters:
        sev = tuple(s.strip().upper() for s in severity if s.strip())
        for s in sev:
            if s not in SEVERITIES:
                raise invalid("severity", f"'{s}' is not one of {', '.join(SEVERITIES)}")
        cats = []
        for c in category:
            key = c.strip().lower().replace("-", "_").replace(" ", "_")
            key = _CATEGORY_ALIASES.get(c.strip().lower(), key)
            if key not in CATEGORY_LABELS:
                raise invalid("category", f"'{c}' is not one of {', '.join(CATEGORY_LABELS.values())}")
            cats.append(key)
        srcs = tuple(s.strip().lower() for s in source if s.strip())
        for s in srcs:
            if s not in SOURCES:
                raise invalid("source", f"'{s}' is not one of {', '.join(SOURCES)}")
        for name, v in (("min_confidence", min_confidence), ("max_confidence", max_confidence)):
            if v is not None and not (0.0 <= v <= 1.0):
                raise invalid(name, "must be between 0 and 1")
        if search is not None and len(search) > 200:
            raise invalid("search", "at most 200 characters")
        if file is not None and len(file) > 500:
            raise invalid("file", "at most 500 characters")
        if page < 1:
            raise invalid("page", "must be 1 or greater")
        if not 1 <= page_size <= 200:
            raise invalid("page_size", "must be between 1 and 200")
        if language is not None and len(language) > 50:
            raise invalid("language", "at most 50 characters")
        if sort not in ("severity", "file", "confidence", "title"):
            raise invalid("sort", "must be severity, file, confidence or title")
        return ScanFilters(sev, tuple(cats), srcs, file or None, min_confidence, max_confidence, search or None, page, page_size, language, sort)

    def findings(self, scan_id: str, f: ScanFilters) -> dict[str, Any]:
        snap = self._snapshot(scan_id)
        if snap["status"] not in TERMINAL_STATES:
            raise conflict("scan_not_finished", "Findings are available once the scan has finished.", status=snap["status"])
        rows, total = self.svc.repo.query_findings(
            scan_id, severities=f.severities, categories=f.categories, sources=f.sources, file=f.file,
            min_confidence=f.min_confidence, max_confidence=f.max_confidence, search=f.search, page=f.page, page_size=f.page_size, language=f.language, sort=f.sort)
        items = [finding_view(scan_id, r["data"]["local_id"], r["data"], r["language"], r["has_patch"]) for r in rows]
        return {"items": items, "total": total, "page": f.page, "page_size": f.page_size,
                "pages": max(1, math.ceil(total / f.page_size)) if total else 0}

    @staticmethod
    def split_finding_id(finding_id: str) -> tuple[str, str]:
        scan_id, sep, local = finding_id.partition(_FINDING_SEP)
        if not sep or not scan_id or not local or len(finding_id) > 200:
            raise invalid("finding_id", f"must look like '<scan_id>{_FINDING_SEP}<finding>'")
        return scan_id, local

    def finding(self, finding_id: str) -> dict[str, Any]:
        scan_id, local = self.split_finding_id(finding_id)
        row = self.svc.repo.get_finding(scan_id, local)
        if row is None:
            raise not_found("finding", finding_id)
        patch = None
        result = self.svc.jobs.result(scan_id)
        if result is not None and row["has_patch"]:
            ids = assign_local_ids(result.findings)
            if local in ids and result.findings[ids.index(local)].fix is not None:
                patch = _patch_dict(result.findings[ids.index(local)].fix)
        view = finding_view(scan_id, local, row["data"], row["language"], row["has_patch"], patch)
        view["context"] = self._context(scan_id, row)
        return view

    def _context(self, scan_id: str, row: dict[str, Any], radius: int = 5, max_lines: int = 40) -> dict[str, Any]:
        """Source lines around the finding, read LIVE from the authorised scan root — only if the file still matches the
        hash recorded at scan time. Otherwise falls back to the stored (redacted) excerpt. Not a general file reader:
        the only input is a finding id."""
        data = row["data"]
        start, end = data["start_line"], data["end_line"]
        stored = {"source": "stored_excerpt", "start_line": start, "stale": False, "note": "",
                  "lines": [{"number": start + i, "text": t} for i, t in enumerate((data.get("code_excerpt") or "").split("\n"))]}
        snap = self.svc.repo.get_scan(scan_id)
        job = self.svc.jobs.get(scan_id)
        root_path = (job.root if job is not None and job.root else None) or (Path(snap["root_path"]) if snap and snap["root_path"] else None)
        if root_path is None:
            stored["note"] = "The scan root is unknown; showing the stored excerpt."
            return stored
        try:
            if not self.svc.settings.path_allowed(Path(root_path)):
                stored["note"] = "The scan root is no longer an authorised root; showing the stored excerpt."
                return stored
            parts = _split_rel(data["file_path"])
            src = read_source(Path(root_path).joinpath(*parts), self.svc.base_config.max_file_bytes, Path(root_path))
        except (OSError, FileReadError, PatchError):
            stored["note"] = "The file could not be read now; showing the stored excerpt."
            return stored
        details = self.svc.repo.get_details(scan_id) or {}
        recorded = {f["path"]: f.get("sha256", "") for f in details.get("files", [])}.get(data["file_path"], "")
        if recorded and recorded != src.sha256:
            stored.update(stale=True, note="The file has changed since the scan, so live context is not shown.")
            return stored
        lo, hi = max(1, start - radius), min(len(src.lines), end + radius)
        hi = min(hi, lo + max_lines - 1)
        text = redact("\n".join(src.lines[lo - 1:hi])).split("\n")
        return {"source": "live_file", "start_line": lo, "stale": False, "note": "",
                "lines": [{"number": lo + i, "text": t} for i, t in enumerate(text)]}

    # ---- events -----------------------------------------------------------------------------
    def poll_events(self, scan_id: str, after: int = 0) -> dict[str, Any]:
        job = self.svc.jobs.get(scan_id)
        if job is None:
            snap = self._snapshot(scan_id)  # 404 if unknown
            return {"events": [self._synthetic_terminal(snap, 1)], "last_seq": 1, "status": snap["status"], "missed_events": False}
        events, missed = job.events.after(after)
        return {"events": events, "last_seq": job.events.last_seq, "status": job.status, "missed_events": missed}

    @staticmethod
    def _synthetic_terminal(snap: dict[str, Any], seq: int) -> dict[str, Any]:
        etype = {"completed": "scan.completed", "failed": "scan.failed", "cancelled": "scan.cancelled"}.get(snap["status"], "scan.failed")
        return {"seq": seq, "type": etype, "scan_id": snap["id"], "timestamp": snap.get("completed_at") or utcnow_iso(),
                "stage": snap["status"], "data": {"status": snap["status"], "findings_count": snap["findings_count"],
                                                   "files_scanned": snap["files_scanned"], "errors": snap.get("errors", []),
                                                   "replayed_from_history": True}}

    def stream_events(self, scan_id: str, last_event_id: int = 0, heartbeat: float = 15.0,
                      should_stop: Callable[[], bool] = lambda: False) -> Iterator[bytes]:
        """Yield SSE frames until the scan reaches a terminal state. Blocking; run it in a worker thread."""
        from .sse import format_comment, format_sse
        job = self.svc.jobs.get(scan_id)
        if job is None:
            snap = self._snapshot(scan_id)
            yield format_sse(self._synthetic_terminal(snap, last_event_id + 1))
            return
        seq = last_event_id
        first = True
        while not should_stop():
            events, missed = job.events.wait_after(seq, heartbeat)
            if first and missed:  # the client missed dropped progress events: send current state first
                snap = scan_view(job.snapshot())
                yield format_sse({"seq": max(seq, 0), "type": "scan.snapshot", "scan_id": scan_id, "timestamp": utcnow_iso(),
                                  "stage": job.status, "data": snap})
            first = False
            if not events:
                if job.events.closed and job.events.last_seq <= seq:
                    return
                yield format_comment("keep-alive")
                continue
            for e in events:
                yield format_sse(e)
                seq = e["seq"]
            if job.events.closed and job.events.last_seq <= seq:
                return


# ------------------------------------------------------------------------------------------ fixes
@dataclass
class _PlanRecord:
    plan: Any
    scan_id: str
    finding_id: str
    file_path: str
    expires: float


_STALE_HINTS = ("changed after", "not found exactly once", "replaced", "different file identity")


class FixService:
    def __init__(self, svc: Services):
        self.svc = svc
        self._plans: "OrderedDict[str, _PlanRecord]" = OrderedDict()
        self._lock = threading.Lock()
        self._apply_lock = threading.Lock()

    def _purge(self) -> None:
        now = time.time()
        for k in [k for k, v in self._plans.items() if v.expires <= now]:
            del self._plans[k]
        while len(self._plans) > 50:
            self._plans.popitem(last=False)

    def preview(self, scan_id: str, finding_id: str) -> dict[str, Any]:
        local = finding_id.partition(_FINDING_SEP)[2] if _FINDING_SEP in finding_id else finding_id
        if _FINDING_SEP in finding_id and finding_id.partition(_FINDING_SEP)[0] != scan_id:
            raise invalid("finding_id", "does not belong to the given scan_id")
        row = self.svc.repo.get_finding(scan_id, local)
        if row is None:
            raise not_found("finding", finding_id)
        result = self.svc.jobs.result(scan_id)
        job = self.svc.jobs.get(scan_id)
        if result is None or job is None or job.root is None:
            raise conflict("scan_not_in_memory", "Fix previews need the scan's full result, which is only kept in memory for "
                           "recent scans (patch bodies are never stored in the history). Re-run the scan.")
        ids = assign_local_ids(result.findings)
        finding = result.findings[ids.index(local)] if local in ids else None
        if finding is None or finding.fix is None:
            raise ApiError(422, "no_suggested_patch", "This finding has no suggested patch.")
        if not self.svc.settings.path_allowed(job.root):
            raise ApiError(403, "target_not_authorized", "The scan root is no longer an authorised root.")
        fix = finding.fix
        base = {"scan_id": scan_id, "finding_id": f"{scan_id}{_FINDING_SEP}{local}", "file_path": finding.file_path,
                "language": row["language"], "original_code": fix.original_code, "replacement_code": fix.replacement_code,
                "explanation": fix.explanation or finding.recommendation, "plan_id": None, "unified_diff": "", "expires_at": None}
        try:
            plan = plan_fix(finding, job.root)
        except PatchError as exc:
            status = "stale" if any(h in str(exc) for h in _STALE_HINTS) else "invalid"
            return {**base, "validation": {"status": status, "reason": str(exc), "checked_at": utcnow_iso()},
                    "expected_impact": {"expected_benefit": fix.expected_benefit, "compatibility_notes": fix.compatibility_notes,
                                        "lines_added": 0, "lines_removed": 0}}
        plan_id = "plan_" + secrets.token_urlsafe(16)
        expires = time.time() + self.svc.settings.plan_ttl_s
        with self._lock:
            self._purge()
            self._plans[plan_id] = _PlanRecord(plan, scan_id, f"{scan_id}{_FINDING_SEP}{local}", finding.file_path, expires)
        added = sum(1 for ln in plan.diff.splitlines() if ln.startswith("+") and not ln.startswith("+++"))
        removed = sum(1 for ln in plan.diff.splitlines() if ln.startswith("-") and not ln.startswith("---"))
        return {**base, "plan_id": plan_id, "unified_diff": plan.diff, "expires_at": _iso(expires),
                "validation": {"status": "valid", "reason": "", "checked_at": utcnow_iso(), "file_sha256": plan.original_sha256},
                "expected_impact": {"expected_benefit": fix.expected_benefit, "compatibility_notes": fix.compatibility_notes,
                                    "lines_added": added, "lines_removed": removed}}

    def apply(self, plan_id: str, confirm: Any) -> dict[str, Any]:
        if confirm is not True:
            raise ApiError(422, "confirmation_required", "Applying a fix requires explicit approval: send \"confirm\": true.")
        with self._lock:
            self._purge()
            rec = self._plans.pop(plan_id, None)  # single use: consumed whether or not the apply succeeds
        if rec is None:
            raise ApiError(404, "plan_not_found", "Unknown, expired or already used fix plan. Request a new preview.", {"id": plan_id})
        if not self.svc.settings.path_allowed(rec.plan.root):
            raise ApiError(403, "target_not_authorized", "The project root is no longer an authorised root.")
        with self._apply_lock:  # one apply at a time
            try:
                res = apply_fix(rec.plan, confirm=lambda _diff: True, backup_root=Path(self.svc.base_config.backup_dir).expanduser())
            except PatchError as exc:
                code = "stale_plan" if any(h in str(exc) for h in _STALE_HINTS) else "patch_rejected"
                raise ApiError(409, code, str(exc), {"plan_id": plan_id}) from exc
        rolled_back = (not res.applied) and "restored" in res.verification
        message = ("The fix was applied and verified." if res.applied else
                   "The fix was NOT applied: " + res.verification)
        return {"applied": res.applied, "plan_id": plan_id, "file_path": rec.file_path, "verification": res.verification,
                "rolled_back": rolled_back, "backup_created": res.backup_path is not None,
                "backup_location": str(Path(self.svc.base_config.backup_dir).expanduser()) if res.backup_path else None,
                "notes": res.notes, "message": message}


# ------------------------------------------------------------------------------------------ reports
_CONTENT_TYPES = {"json": ("application/json", ".json"), "markdown": ("text/markdown; charset=utf-8", ".md"),
                  "sarif": ("application/sarif+json", ".sarif")}


class ReportService:
    def __init__(self, svc: Services):
        self.svc = svc

    def _result_from_storage(self, scan_id: str, snap: dict[str, Any]) -> ScanResult:
        details = self.svc.repo.get_details(scan_id) or {}
        findings = [Finding.from_dict(r["data"]) for r in self.svc.repo.all_findings(scan_id)]
        return ScanResult(tool_version=details.get("tool", {}).get("version", __version__), mode=details.get("mode", "path"),
                          root_name=details.get("root", ""), started_at=details.get("started_at", ""),
                          finished_at=details.get("finished_at", ""), findings=findings,
                          files=[FileRecord(**f) for f in details.get("files", [])],
                          skipped=[SkippedFile(**s) for s in details.get("skipped", [])],
                          warnings=list(details.get("warnings", [])), ai=AIStatus(**details.get("ai", {})),
                          duplicates_removed=details.get("summary", {}).get("duplicates_removed", 0), complete=bool(details.get("complete")))

    def render(self, scan_id: str, fmt: str) -> tuple[bytes, str, str]:
        if fmt not in REPORT_FORMATS:
            raise invalid("format", f"must be one of {', '.join(REPORT_FORMATS)}")
        snap = self.svc.scans._snapshot(scan_id)  # noqa: SLF001
        if snap["status"] not in TERMINAL_STATES:
            raise conflict("scan_not_finished", "Reports are available once the scan has finished.", status=snap["status"])
        result = self.svc.jobs.result(scan_id) or self._result_from_storage(scan_id, snap)
        body = export(result, fmt).encode("utf-8")  # redacted; relative paths; patch bodies only for in-memory results
        ctype, ext = _CONTENT_TYPES[fmt]
        return body, ctype, f"codeguard-{scan_id}{ext}"


# ------------------------------------------------------------------------------------------ settings
_SETTING_RULES: dict[str, Callable[[Any], Any]] = {}


def _rule(name: str) -> Callable[[Callable[[Any], Any]], Callable[[Any], Any]]:
    def deco(fn: Callable[[Any], Any]) -> Callable[[Any], Any]:
        _SETTING_RULES[name] = fn
        return fn
    return deco


def _int_in(name: str, lo: int, hi: int) -> Callable[[Any], int]:
    def check(v: Any) -> int:
        if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
            raise invalid(name, f"must be an integer between {lo} and {hi}")
        return v
    return check


@_rule("model")
def _model(v: Any) -> str:
    if not isinstance(v, str) or not _MODEL_RE.match(v):
        raise invalid("model", "must be a model name such as 'qwen2.5-coder:3b'")
    return v


@_rule("ai_enabled_default")
def _ai_default(v: Any) -> bool:
    if not isinstance(v, bool):
        raise invalid("ai_enabled_default", "must be true or false")
    return v


@_rule("exclude_patterns")
def _excl(v: Any) -> list[str]:
    if not isinstance(v, list) or len(v) > 50 or any(not isinstance(p, str) or not p.strip() or len(p) > 200 or "\x00" in p for p in v):
        raise invalid("exclude_patterns", "must be a list of up to 50 non-empty glob strings")
    return v


_SETTING_RULES.update({"num_ctx": _int_in("num_ctx", 512, 131072), "chunk_max_lines": _int_in("chunk_max_lines", 20, 2000),
                       "inference_timeout_s": _int_in("inference_timeout_s", 1, 3600),
                       "max_file_bytes": _int_in("max_file_bytes", 1024, 10_000_000),
                       "history_limit": _int_in("history_limit", 1, 1000)})


class SettingsService:
    def __init__(self, svc: Services):
        self.svc = svc

    def get(self) -> dict[str, Any]:
        cfg = self.svc.effective_config()
        saved = self.svc.repo.get_settings()
        return {"model": cfg.model, "provider": cfg.provider, "ai_enabled_default": bool(saved.get("ai_enabled_default", True)),
                "num_ctx": cfg.num_ctx, "chunk_max_lines": cfg.chunk_max_lines, "inference_timeout_s": cfg.inference_timeout_s,
                "max_file_bytes": cfg.max_file_bytes, "exclude_patterns": list(saved.get("exclude_patterns", [])),
                "history_limit": self.svc.history_limit, "ollama_host": cfg.ollama_host if cfg.provider == "ollama" else "in-process",
                "allowed_roots": [str(r) for r in self.svc.settings.allow_roots], "telemetry": False,
                "supported_updates": sorted(_SETTING_RULES)}

    def update(self, values: Any) -> dict[str, Any]:
        if not isinstance(values, dict) or not values:
            raise ApiError(422, "validation_error", "Send a JSON object with at least one supported setting.",
                           {"supported": sorted(_SETTING_RULES)})
        unsupported = sorted(set(values) - set(_SETTING_RULES))
        if unsupported:
            raise ApiError(422, "unsupported_setting", f"Not changeable via the API: {', '.join(unsupported)}. Bind address, "
                           "authorised roots, the model endpoint and CORS origins are fixed at launch.",
                           {"unsupported": unsupported, "supported": sorted(_SETTING_RULES)})
        clean = {k: _SETTING_RULES[k](v) for k, v in values.items()}
        trial = dataclasses.replace(self.svc.effective_config())
        for k, v in clean.items():  # cross-field validation on a trial copy before anything is saved
            if k in ("model", "num_ctx", "chunk_max_lines", "inference_timeout_s", "max_file_bytes"):
                setattr(trial, k, v)
        try:
            trial.validate()
        except ConfigError as exc:
            raise ApiError(422, "validation_error", str(exc)) from exc
        self.svc.repo.set_settings(clean)
        if "history_limit" in clean:
            self.svc.history_limit = self.svc.jobs.history_limit = clean["history_limit"]
            self.svc.repo.prune(clean["history_limit"], protect=self.svc.jobs.active_ids())
        return self.get()
