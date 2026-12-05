"""Background scan execution: a bounded queue, worker threads, live state, honest progress, cancellation.

Progress is derived ONLY from completed work reported by the engine (files finished / files discovered);
no percentage is ever invented. Cancellation is cooperative: it takes effect at the next file/chunk
boundary (an in-flight model request cannot be aborted safely), and is documented as such.
"""
from __future__ import annotations

import logging
import queue
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

from ..core.config import Config
from ..core.exceptions import CodeGuardError
from ..core.models import ScanResult, utcnow_iso
from ..core.orchestrator import Orchestrator, ScanRequest
from ..core.redaction import redact
from ..reporting.formatter import redacted_dict
from ..storage import ScanRepository
from .contract import MODE_TO_ENGINE, TERMINAL_STATES
from .errors import ApiError, conflict
from .sse import EventLog
from .settings import ApiSettings

log = logging.getLogger("codeguard.api")
_PROGRESS_MIN_INTERVAL = 0.1  # seconds between progress events (lifecycle events are never throttled)


def assign_local_ids(findings: list) -> list[str]:
    """Unique per-scan finding ids (engine ids can collide); deterministic so persistence and lookups agree."""
    used: set[str] = set()
    out = []
    for f in findings:
        fid, n = f.id, 2
        while fid in used:
            fid, n = f"{f.id}-{n}", n + 1
        used.add(fid)
        out.append(fid)
    return out


class ScanCancelled(CodeGuardError):
    """Raised inside the engine's progress callback to stop a scan at the next safe boundary."""


@dataclass
class ScanJob:
    scan_id: str
    target: Path
    mode: str                      # API mode: full | git_diff | git_staged
    ai_enabled: bool
    model: str
    exclude_patterns: list[str]
    config: Config
    created_at: str = field(default_factory=utcnow_iso)
    status: str = "queued"
    stage: str = "queued"
    files_discovered: int = 0
    files_scanned: int = 0
    current_file: Optional[str] = None
    findings_count: int = 0
    severity_counts: dict[str, int] = field(default_factory=dict)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    root: Optional[Path] = None
    result: Optional[ScanResult] = None
    events: EventLog = field(init=False)
    cancel: threading.Event = field(default_factory=threading.Event)
    lock: threading.RLock = field(default_factory=threading.RLock)

    def __post_init__(self) -> None:
        self.events = EventLog(self.scan_id)

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            return {
                "id": self.scan_id, "status": self.status, "stage": self.stage, "mode": self.mode,
                "target_path": str(self.target), "root_path": str(self.root or ""), "ai_enabled": self.ai_enabled,
                "model": self.model, "provider": self.config.provider, "exclude_patterns": list(self.exclude_patterns),
                "created_at": self.created_at, "started_at": self.started_at, "completed_at": self.completed_at,
                "files_discovered": self.files_discovered, "files_scanned": self.files_scanned,
                "current_file": self.current_file, "findings_count": self.findings_count,
                "severity_counts": dict(self.severity_counts), "errors": list(self.errors), "warnings": list(self.warnings),
                "tool_version": "",
            }


class JobManager:
    def __init__(self, repo: ScanRepository, settings: ApiSettings, *,
                 orchestrator_factory: Optional[Callable[..., Orchestrator]] = None, workers: int = 1):
        self.repo, self.settings = repo, settings
        self._factory = orchestrator_factory or (lambda config, progress: Orchestrator(config, progress=progress))
        self._queue: "queue.Queue[ScanJob]" = queue.Queue(maxsize=settings.max_queued_scans)
        self._jobs: dict[str, ScanJob] = {}
        self._results: "OrderedDict[str, ScanResult]" = OrderedDict()
        self._lock = threading.RLock()
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._workers = workers
        self.history_limit = 100

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        n = self.repo.mark_interrupted(utcnow_iso())
        if n:
            log.warning("marked %d interrupted scan(s) as failed", n)
        for i in range(self._workers):
            t = threading.Thread(target=self._worker, name=f"codeguard-scan-{i}", daemon=True)
            t.start()
            self._threads.append(t)

    def shutdown(self, timeout: float = 10.0) -> None:
        """Stop accepting work, cancel everything in flight and wait (bounded) for workers to finish."""
        self._stop.set()
        with self._lock:
            for job in self._jobs.values():
                if job.status not in TERMINAL_STATES:
                    job.cancel.set()
        deadline = time.monotonic() + timeout
        for t in self._threads:
            t.join(max(0.0, deadline - time.monotonic()))
        self._threads = [t for t in self._threads if t.is_alive()]

    # ------------------------------------------------------------------ queries
    def get(self, scan_id: str) -> Optional[ScanJob]:
        with self._lock:
            return self._jobs.get(scan_id)

    def active_for(self, target: Path, mode: str) -> Optional[ScanJob]:
        with self._lock:
            for j in self._jobs.values():
                if j.target == target and j.mode == mode and j.status not in TERMINAL_STATES:
                    return j
        return None

    def active_ids(self) -> list[str]:
        with self._lock:
            return [j.scan_id for j in self._jobs.values() if j.status not in TERMINAL_STATES]

    def result(self, scan_id: str) -> Optional[ScanResult]:
        with self._lock:
            return self._results.get(scan_id)

    def forget(self, scan_id: str) -> None:
        with self._lock:
            self._jobs.pop(scan_id, None)
            self._results.pop(scan_id, None)

    # ------------------------------------------------------------------ submit / cancel
    def submit(self, job: ScanJob) -> None:
        with self._lock:
            if self._stop.is_set():
                raise ApiError(503, "shutting_down", "The backend is shutting down.")
            self.repo.create_scan({**job.snapshot(), "id": job.scan_id})
            try:
                self._queue.put_nowait(job)
            except queue.Full:
                self.repo.delete_scan(job.scan_id)
                raise ApiError(429, "queue_full", f"Too many scans are queued (limit {self.settings.max_queued_scans}). Try again later.")
            self._jobs[job.scan_id] = job
        job.events.append("scan.stage", "queued", {"status": "queued"})
        log.info("scan queued", extra={"scan_id": job.scan_id, "mode": job.mode, "ai": job.ai_enabled})

    def cancel(self, scan_id: str) -> str:
        job = self.get(scan_id)
        if job is None:
            raise ApiError(404, "scan_not_found", "Scan not found or already finished.", {"id": scan_id})
        with job.lock:
            if job.status in TERMINAL_STATES:
                raise conflict("scan_already_finished", f"The scan already {job.status}.", status=job.status)
            job.cancel.set()
            if job.status == "queued":  # never started: finish it right away
                self._finish(job, "cancelled", "cancelled")
        return job.status

    # ------------------------------------------------------------------ worker
    def _worker(self) -> None:
        while not self._stop.is_set():
            try:
                job = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                if job.status == "queued" and not job.cancel.is_set():
                    self._run(job)
                elif job.status == "queued":
                    with job.lock:
                        self._finish(job, "cancelled", "cancelled")
            except Exception:  # noqa: BLE001 — a worker must never die
                log.exception("scan worker error", extra={"scan_id": job.scan_id})
                with job.lock:
                    if job.status not in TERMINAL_STATES:
                        job.errors.append("Internal error while running the scan.")
                        self._finish(job, "failed", "failed")
            finally:
                self._queue.task_done()

    def _set_stage(self, job: ScanJob, status: str, event_data: Optional[dict[str, Any]] = None) -> None:
        with job.lock:
            if job.status == status or job.status in TERMINAL_STATES:
                return
            job.status = job.stage = status
        self.repo.update_scan(job.scan_id, status=status, stage=status)
        job.events.append("scan.stage", status, {"status": status, **(event_data or {})})

    def _progress_callback(self, job: ScanJob) -> Callable[[str, int, int, str], None]:
        last: dict[str, float] = {}

        def throttled(kind: str, force: bool = False) -> bool:
            now = time.monotonic()
            if force or now - last.get(kind, 0.0) >= _PROGRESS_MIN_INTERVAL:
                last[kind] = now
                return True
            return False

        def on_progress(stage: str, cur: int, total: int, msg: str) -> None:
            if job.cancel.is_set():
                raise ScanCancelled("scan cancelled")
            if stage == "discovered":
                with job.lock:
                    job.files_discovered = total
                self.repo.update_scan(job.scan_id, files_discovered=total)
                job.events.append("scan.files_discovered", job.status, {"files_discovered": total})
                self._set_stage(job, "scanning")
            elif stage == "files":
                with job.lock:
                    job.current_file = msg
            elif stage == "file_done":
                with job.lock:
                    job.files_scanned, job.files_discovered, job.current_file = cur, total, msg
                if throttled("static", force=(cur == total)):
                    job.events.append("scan.static_progress", job.status,
                                      {"files_completed": cur, "files_total": total, "file": msg})
            elif stage == "ai":
                self._set_stage(job, "analyzing")
                with job.lock:
                    job.current_file = msg.split(" (part")[0]
                if throttled("ai"):
                    job.events.append("scan.ai_progress", "analyzing", {"file": job.current_file, "chunk": cur, "chunks_in_file": total})
            elif stage == "finalize":
                self._set_stage(job, "generating_findings")

        return on_progress

    def _run(self, job: ScanJob) -> None:
        t0 = time.monotonic()
        with job.lock:
            job.started_at = utcnow_iso()
        self.repo.update_scan(job.scan_id, started_at=job.started_at)
        self._set_stage(job, "initializing")
        job.events.append("scan.started", "initializing", {"mode": job.mode, "ai_enabled": job.ai_enabled, "model": job.model})
        try:
            orch = self._factory(job.config, self._progress_callback(job))
            result = orch.scan(ScanRequest(targets=[job.target], mode=MODE_TO_ENGINE[job.mode], use_ai=job.ai_enabled,
                                           model=job.model or None))
            job.root = orch.last_root
            self._set_stage(job, "generating_findings")
            self._persist(job, result)
            with self._lock:
                self._results[job.scan_id] = result
                while len(self._results) > self.settings.keep_results_in_memory:
                    self._results.popitem(last=False)
            job.events.append("scan.findings_generated", "generating_findings",
                              {"findings_count": job.findings_count, "severity_counts": job.severity_counts})
            with job.lock:
                self._finish(job, "completed", "completed")
        except ScanCancelled:
            with job.lock:
                self._finish(job, "cancelled", "cancelled")
        except CodeGuardError as exc:
            with job.lock:
                job.errors.append(redact(str(exc)))
                self._finish(job, "failed", "failed")
        except Exception:  # noqa: BLE001
            log.exception("scan failed", extra={"scan_id": job.scan_id})
            with job.lock:
                job.errors.append("Internal error while running the scan.")
                self._finish(job, "failed", "failed")
        finally:
            log.info("scan finished", extra={"scan_id": job.scan_id, "status": job.status, "files": job.files_scanned,
                                             "findings": job.findings_count, "seconds": round(time.monotonic() - t0, 2)})

    def _persist(self, job: ScanJob, result: ScanResult) -> None:
        """Store redacted finding records (NO patch bodies, NO source files) and scan details in one transaction."""
        data = redacted_dict(result)
        lang = {f["path"]: f["language"] for f in data["files"]}
        rows = []
        for fid, f, orig in zip(assign_local_ids(result.findings), data["findings"], result.findings):
            f = dict(f, fix=None)
            rows.append({"finding_id": fid, "severity": f["severity"], "category": f["category"], "source": f["source"],
                         "language": lang.get(f["file_path"], ""), "file_path": f["file_path"], "start_line": f["start_line"],
                         "end_line": f["end_line"], "confidence": f["confidence"], "title": f["title"],
                         "has_patch": orig.fix is not None, "data": dict(f, local_id=fid)})
        details = {k: v for k, v in data.items() if k not in ("findings",)}
        self.repo.save_results(job.scan_id, rows, details)
        counts = data["summary"]["by_severity"]
        with job.lock:
            job.findings_count = len(rows)
            job.severity_counts = counts
            job.files_scanned = len(result.files)
            job.warnings = [redact(w) for w in result.warnings]
            job.result = result

    def _finish(self, job: ScanJob, status: str, stage: str) -> None:
        """Terminal transition (caller holds job.lock). Persists, emits the terminal event, prunes history."""
        if job.status in TERMINAL_STATES:
            return
        job.status, job.stage, job.completed_at = status, stage, utcnow_iso()
        self.repo.update_scan(job.scan_id, status=status, stage=stage, completed_at=job.completed_at,
                              files_discovered=job.files_discovered, files_scanned=job.files_scanned,
                              findings_count=job.findings_count, severity_counts=job.severity_counts,
                              errors=job.errors, warnings=job.warnings, root_name=(job.root.name if job.root else ""),
                              root_path=str(job.root or ""))
        data = {"status": status, "findings_count": job.findings_count, "files_scanned": job.files_scanned,
                "files_discovered": job.files_discovered, "errors": list(job.errors), "warnings_count": len(job.warnings)}
        job.events.append({"completed": "scan.completed", "failed": "scan.failed", "cancelled": "scan.cancelled"}[status], status, data)
        self.repo.prune(self.history_limit, protect=self.active_ids())
