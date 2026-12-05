"""Scan orchestration. The CLI and the dashboard both call Orchestrator.scan() — nothing else."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from .. import __version__
from ..analyzers.ai_analyzer import AIAnalysisAborted, AIAnalyzer
from ..analyzers.bandit_adapter import bandit_available, run_bandit
from ..analyzers.base import FileContext
from ..analyzers.performance_analyzer import PerformanceAnalyzer
from ..analyzers.security_analyzer import SecurityAnalyzer
from ..analyzers.static_analyzer import StaticAnalyzer
from ..llm.base import LLMProvider
from ..llm.model_manager import ModelManager
from ..scanner.file_discovery import SourceFile, classify_file, discover_files, read_source
from ..scanner.git_analyzer import changed_files
from .pathsafety import identity_of
from .classification import classify, dedupe, sort_findings
from .config import Config
from .exceptions import CodeGuardError, FileReadError, ModelNotFoundError, ProviderUnavailableError
from .models import AIStatus, FileRecord, Finding, ScanResult, SkippedFile, utcnow_iso

ProgressCallback = Callable[[str, int, int, str], None]  # (stage, current, total, message)
DIFF_CONTEXT_LINES = 2


@dataclass
class ScanRequest:
    targets: list[Path] = field(default_factory=lambda: [Path(".")])
    mode: str = "path"            # "path" | "diff" | "staged"
    base: Optional[str] = None    # git ref for diff mode
    use_static: bool = True
    use_ai: bool = True
    model: Optional[str] = None


def _in_focus(f: Finding, ranges: list[tuple[int, int]]) -> bool:
    return any(f.start_line <= e + DIFF_CONTEXT_LINES and s - DIFF_CONTEXT_LINES <= f.end_line for s, e in ranges)


class Orchestrator:
    def __init__(self, config: Config, provider: Optional[LLMProvider] = None, progress: Optional[ProgressCallback] = None):
        self.config = config.validate()
        self.provider = provider
        self.progress = progress or (lambda *_: None)
        self._owns_provider = False
        self.last_root: Optional[Path] = None  # absolute scan root of the most recent scan (for patch previews)

    # ------------------------------------------------------------------ discovery
    def _discover(self, req: ScanRequest):  # type: ignore[no-untyped-def]
        if req.mode == "path":
            d = discover_files(req.targets, self.config)
            return d.root, d.files, d.skipped, {}, d.root_id
        root, changes = changed_files(req.targets[0] if req.targets else Path("."), staged=(req.mode == "staged"), base=req.base)
        files: list[SourceFile] = []
        skipped: list[SkippedFile] = []
        for rel in sorted(changes):
            res = classify_file(root / rel, root, self.config, check_parents=True)
            (files if isinstance(res, SourceFile) else skipped).append(res)  # type: ignore[arg-type]
        try:
            root_id = identity_of(root)
        except OSError:
            root_id = None
        return root, files, skipped, {k: v for k, v in changes.items() if v}, root_id

    # ------------------------------------------------------------------ AI setup
    def _prepare_ai(self, req: ScanRequest, result: ScanResult) -> Optional[AIAnalyzer]:
        ai = result.ai
        ai.requested = req.use_ai
        ai.model = req.model or self.config.model
        ai.provider = self.config.provider
        if not req.use_ai:
            ai.reason = "disabled (--no-ai)"
            return None
        manager = ModelManager(self.config, self.provider)
        try:
            info = manager.ensure_ready(ai.model)
            if self.config.provider == "llama_cpp":
                ai.model = info.name  # report the actual GGUF file, not the unrelated default model name
        except CodeGuardError as exc:
            ai.available, ai.reason = False, str(exc)
            result.warnings.append(f"AI analysis skipped — {exc} Static analysis still ran.")
            return None
        ai.available = True
        self._owns_provider = self.provider is None
        self.provider = manager.provider
        if not manager.provider.enforces_timeout:
            result.warnings.append(
                f"The '{manager.provider.name}' provider cannot interrupt a running inference, so inference_timeout_s "
                f"({self.config.inference_timeout_s}s) is NOT enforced; runtime is bounded only by max_output_tokens "
                f"({self.config.max_output_tokens}) and num_ctx ({self.config.num_ctx}). Use the Ollama provider for hard timeouts.")
        return AIAnalyzer(manager.provider, self.config, model=ai.model,
                          on_chunk=lambda f, i, n: self.progress("ai", i, n, f"{f} (part {i}/{n})"))

    # ------------------------------------------------------------------ scan
    def scan(self, req: ScanRequest) -> ScanResult:
        try:
            return self._scan(req)
        finally:
            if self._owns_provider and self.provider is not None:
                self.provider.close()  # e.g. free a llama.cpp model; never closes a caller-supplied provider
                self.provider = None
                self._owns_provider = False

    def _scan(self, req: ScanRequest) -> ScanResult:
        t0 = time.monotonic()
        root, files, skipped, focus, root_id = self._discover(req)
        self.last_root = root
        self.progress("discovered", len(files), len(files), f"{len(files)} file(s) to scan")
        result = ScanResult(tool_version=__version__, mode=req.mode, root_name=root.name or str(root),
                            started_at=utcnow_iso(), skipped=list(skipped))
        link_skips = [s for s in skipped if "symlink" in s.reason and s.kind == "file" or "passes through symlink" in s.reason]
        if req.mode == "path" and link_skips and not files:
            result.warnings.append("Nothing was scanned: every scan target is, or passes through, a symlink. CodeGuard never "
                                   "follows symlinks; pass the real path instead.")
        ai_analyzer = self._prepare_ai(req, result)
        analyzers = [StaticAnalyzer(), SecurityAnalyzer(), PerformanceAnalyzer()] if req.use_static else []
        findings: list[Finding] = []
        py_paths: list[Path] = []
        total = len(files)
        for i, sf in enumerate(files, start=1):
            self.progress("files", i, total, sf.rel_path)
            try:
                src = read_source(sf.path, self.config.max_file_bytes, root, root_id)
            except FileReadError as exc:
                result.skipped.append(SkippedFile(sf.rel_path, str(exc)))
                self.progress("file_done", i, total, sf.rel_path)
                continue
            ctx = FileContext.build(sf.rel_path, sf.language.name, sf.language.support, src.text, src.lines)
            rec = FileRecord(sf.rel_path, sf.language.name, sf.language.support, len(src.lines), src.encoding, sha256=src.sha256)
            file_findings: list[Finding] = []
            for a in analyzers:
                try:
                    file_findings.extend(a.analyze(ctx))
                    rec.analyzers.append(a.name)
                except (RecursionError, Exception) as exc:  # noqa: BLE001 — never let one file abort the scan
                    result.warnings.append(f"{sf.rel_path}: the {a.name} analyzer failed ({type(exc).__name__}); "
                                           "findings for this file may be incomplete.")
            for failure in ctx.failures[:5]:
                result.warnings.append(f"{sf.rel_path}: analysis incomplete — {failure}")
            if sf.language.name == "python":
                py_paths.append(sf.path)
            if ai_analyzer is not None:
                try:
                    r = ai_analyzer.analyze_file(ctx, focus.get(sf.rel_path))
                    file_findings.extend(r.findings)
                    rec.analyzers.append("ai")
                    rec.ai_chunks = r.chunks_ok
                    ai = result.ai
                    ai.chunks_total += r.chunks_total
                    ai.chunks_ok += r.chunks_ok
                    ai.chunks_failed += r.chunks_failed
                    ai.findings_rejected += r.rejected
                    ai.retries += r.retries
                    result.warnings.extend(r.errors[:3])
                    if r.chunks_skipped:
                        result.warnings.append(f"{sf.rel_path}: {r.chunks_skipped} chunk(s) not analysed by AI (max_ai_chunks budget reached).")
                except (ProviderUnavailableError, ModelNotFoundError, AIAnalysisAborted) as exc:
                    result.ai.available, result.ai.reason = False, str(exc)
                    result.warnings.append(f"AI analysis stopped — {exc} Remaining files were analysed statically only.")
                    ai_analyzer = None
            if focus:
                file_findings = [f for f in file_findings if _in_focus(f, focus.get(sf.rel_path, []))]
            findings.extend(file_findings)
            result.files.append(rec)
            self.progress("file_done", i, total, sf.rel_path)
        if req.use_static and self.config.use_bandit and py_paths and bandit_available():
            try:
                for f in run_bandit(py_paths, root):
                    if not focus or _in_focus(f, focus.get(f.file_path, [])):
                        findings.append(f)
            except Exception as exc:  # noqa: BLE001 — optional tool must never break a scan
                result.warnings.append(f"Bandit integration failed and was skipped: {exc}")
        self.progress("finalize", total, total, "de-duplicating and classifying findings")
        kept, removed = dedupe([classify(f) for f in findings])
        result.findings = sort_findings(kept)
        result.duplicates_removed = removed
        result.finished_at = utcnow_iso()
        result.complete = True
        self.progress("done", total, total, f"{len(result.findings)} findings in {time.monotonic() - t0:.1f}s")
        return result
