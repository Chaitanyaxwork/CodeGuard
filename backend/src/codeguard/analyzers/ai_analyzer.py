"""Local-LLM analysis: chunking → hardened prompt → strict JSON validation → verified findings.

Safety properties enforced here (all covered by tests):
* Scanned code is data. It is fenced with a random nonce and the system prompt forbids obeying it.
* Model output is accepted only if it is valid JSON matching the schema; anything else is rejected.
* File path, excerpt and line mapping come from CodeGuard, never from the model.
* A suggested patch is kept only if its 'original_code' really exists at the reported lines
  (and, for Python, the patched file still parses). Otherwise the finding is kept without the patch.
* Retries are bounded; repeated provider failures abort AI analysis instead of looping.
"""
from __future__ import annotations

import ast
import json
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from ..core.config import Config
from ..core.exceptions import (InferenceTimeoutError, InvalidModelResponseError, LLMError,
                               ModelNotFoundError, ProviderUnavailableError, ValidationError)
from ..core.models import (CODE_MAX, TITLE_MAX, Finding, Source, SuggestedFix, coerce_category,
                           coerce_confidence, coerce_line, coerce_severity, coerce_text, make_finding_id)
from ..core.redaction import redact
from ..llm.base import LLMProvider
from ..llm.prompt_templates import build_messages, new_nonce, render_chunk, repair_message
from ..scanner.chunker import Chunk, chunk_lines
from .base import FileContext


class AIAnalysisAborted(LLMError):
    """Too many consecutive failures; AI analysis for this scan was stopped."""


@dataclass
class AIFileResult:
    findings: list[Finding] = field(default_factory=list)
    chunks_total: int = 0
    chunks_ok: int = 0
    chunks_failed: int = 0
    chunks_skipped: int = 0
    rejected: int = 0
    retries: int = 0
    errors: list[str] = field(default_factory=list)


def extract_json(raw: str) -> Any:
    """Strictly parse model output: pure JSON, optionally wrapped in a single markdown fence."""
    text = (raw or "").strip()
    if not text:
        raise InvalidModelResponseError("empty response")
    if text.startswith("```"):
        text = re.sub(r"^```[A-Za-z0-9_-]*[ \t]*\n?", "", text)
        text = re.sub(r"\n?```\s*$", "", text)
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        raise InvalidModelResponseError(f"response is not valid JSON ({exc.msg} at character {exc.pos})") from exc


def _verify_fix(fix: SuggestedFix, ctx: FileContext, start: int, end: int) -> Optional[str]:
    """Return None if the fix is applicable, otherwise the reason it must be discarded."""
    lo, hi = max(0, start - 3), min(len(ctx.lines), end + 2)
    region = "\n".join(ctx.lines[lo:hi])
    needle = fix.original_code.strip("\n")
    if not needle.strip():
        return "empty original_code"
    if region.count(needle) != 1:
        return "original_code was not found exactly once at the reported lines"
    if fix.replacement_code.strip("\n") == needle:
        return "replacement is identical to the original"
    if ctx.language == "python":
        patched = ctx.text.replace(needle, fix.replacement_code.strip("\n"), 1)
        try:
            ast.parse(patched)
        except SyntaxError:
            return "applying the patch would produce a Python syntax error"
    return None


def _finding_from_item(item: Any, ctx: FileContext, chunk: Chunk) -> Finding:
    if not isinstance(item, dict):
        raise ValidationError("finding must be an object")
    title = coerce_text(item.get("title"), "title", TITLE_MAX, required=True)
    category = coerce_category(item.get("category"))
    severity = coerce_severity(item.get("severity"))
    confidence = coerce_confidence(item["confidence"]) if "confidence" in item else 0.5
    start = coerce_line(item.get("start_line"), "start_line")
    end = coerce_line(item.get("end_line", start), "end_line")
    if not chunk.contains(start):
        raise ValidationError(f"start_line {start} is outside the analysed region {chunk.start_line}-{chunk.end_line}")
    end = min(max(end, start), chunk.end_line)
    notes: list[str] = []
    fix: Optional[SuggestedFix] = None
    if item.get("suggested_fix"):
        try:
            candidate = SuggestedFix.from_dict(item["suggested_fix"])
            problem = _verify_fix(candidate, ctx, start, end)
            if problem:
                notes.append(f"Model-suggested patch discarded: {problem}.")
            else:
                fix = candidate
        except ValidationError as exc:
            notes.append(f"Model-suggested patch discarded: {exc}.")
    return Finding(
        id=make_finding_id(ctx.rel_path, title.lower(), start, category.value),
        title=title, category=category, severity=severity, confidence=confidence, source=Source.AI,
        file_path=ctx.rel_path, start_line=start, end_line=end, code_excerpt=ctx.excerpt(start, end),
        explanation=coerce_text(item.get("explanation"), "explanation", required=True),
        impact=coerce_text(item.get("impact"), "impact"),
        conditions=coerce_text(item.get("conditions"), "conditions"),
        recommendation=coerce_text(item.get("recommendation"), "recommendation"),
        fix=fix, notes=notes,
    )


def parse_ai_response(raw: str, ctx: FileContext, chunk: Chunk, max_findings: int = 15) -> tuple[list[Finding], int]:
    """Validate a raw model reply. Returns (valid findings, number of rejected items).

    Raises InvalidModelResponseError when the reply as a whole is unusable (caller may retry).
    """
    data = extract_json(raw)
    if isinstance(data, dict):
        items = data.get("findings")
    elif isinstance(data, list):
        items = data
    else:
        items = None
    if not isinstance(items, list):
        raise InvalidModelResponseError("JSON must be an object with a 'findings' array")
    findings: list[Finding] = []
    rejected = max(0, len(items) - max_findings)
    for item in items[:max_findings]:
        try:
            findings.append(_finding_from_item(item, ctx, chunk))
        except ValidationError:
            rejected += 1
    return findings, rejected


class AIAnalyzer:
    name = "ai"

    def __init__(self, provider: LLMProvider, config: Config, model: Optional[str] = None,
                 on_chunk: Optional[Callable[[str, int, int], None]] = None):
        self.provider = provider
        self.config = config
        self.model = model or config.model
        self.on_chunk = on_chunk
        self._consecutive_failures = 0
        self.chunks_started = 0

    def _call(self, ctx: FileContext, chunk: Chunk) -> tuple[list[Finding], int, int]:
        nonce = new_nonce()
        code_text = render_chunk(chunk)
        if self.config.redact_before_inference:
            code_text = redact(code_text)
        messages = build_messages(rel_path=ctx.rel_path, language=ctx.language, chunk=chunk, total_lines=len(ctx.lines),
                                  nonce=nonce, max_findings=self.config.max_findings_per_chunk, code_text=code_text)
        retries = 0
        while True:
            raw = self.provider.generate(messages, model=self.model, json_mode=True)
            try:
                findings, rejected = parse_ai_response(raw, ctx, chunk, self.config.max_findings_per_chunk)
                return findings, rejected, retries
            except InvalidModelResponseError as exc:
                if retries >= self.config.max_retries:
                    raise
                retries += 1
                messages = [*messages, {"role": "assistant", "content": raw[:1500]}, repair_message(str(exc))]

    def analyze_file(self, ctx: FileContext, focus: Optional[list[tuple[int, int]]] = None) -> AIFileResult:
        result = AIFileResult()
        chunks = chunk_lines(ctx.lines, self.config.chunk_max_lines, self.config.chunk_overlap_lines, self.config.chunk_max_chars)
        if focus:
            chunks = [c for c in chunks if any(c.start_line <= e and s <= c.end_line for s, e in focus)]
        result.chunks_total = len(chunks)
        for chunk in chunks:
            if self.chunks_started >= self.config.max_ai_chunks:
                result.chunks_skipped += 1
                continue
            self.chunks_started += 1
            if self.on_chunk:
                self.on_chunk(ctx.rel_path, chunk.index + 1, chunk.total)
            try:
                findings, rejected, retries = self._call(ctx, chunk)
            except (ProviderUnavailableError, ModelNotFoundError):
                raise  # fatal for the whole scan: caller reports it and continues without AI
            except (InferenceTimeoutError, InvalidModelResponseError, LLMError) as exc:
                result.chunks_failed += 1
                result.errors.append(f"{ctx.rel_path} lines {chunk.start_line}-{chunk.end_line}: {exc}")
                self._consecutive_failures += 1
                if self._consecutive_failures >= self.config.max_consecutive_ai_failures:
                    raise AIAnalysisAborted(
                        f"stopped AI analysis after {self._consecutive_failures} consecutive failures (last: {exc})") from exc
                continue
            self._consecutive_failures = 0
            result.chunks_ok += 1
            result.retries += retries
            result.rejected += rejected
            result.findings.extend(findings)
        return result
