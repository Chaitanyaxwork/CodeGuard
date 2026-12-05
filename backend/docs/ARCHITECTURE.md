# Architecture

```
scanner/            discover → read safely → chunk (line numbers preserved) → git changed-line ranges
analyzers/          rules (registry) ─ static / security / performance (deterministic) + ai_analyzer + bandit_adapter
llm/                LLMProvider ABC → ollama_provider (urllib, loopback, no proxies) | llama_cpp_provider (optional)
                    model_manager (detect, list, select, health, setup help) · prompt_templates (hardened prompts)
core/               models (validated dataclasses) · config · orchestrator · classification (severity + dedupe) ·
                    patching (plan → confirm → private backup → apply → verify → rollback) · redaction · exceptions ·
                    pathsafety (lstat-based component vetting, O_NOFOLLOW opens — shared by discovery/patching/backups)
reporting/          formatter (shared) · json · markdown · sarif 2.1.0   (all redacted, root-relative paths)
cli/                commands (pure logic) · render (Rich, escapes scanned text) · main (Typer)
api/                FastAPI app (thin) over framework-independent services: services · job_manager (queue, workers, honest progress,
                    cancellation) · sse (event log) · security (tokens, Host/Origin) · middleware (pure ASGI: Host, CORS, body limit, CSRF/token,
                    headers, request id) · settings (launch-time bind/roots/origins) · schemas/routes/app/server (web stack, lazily imported)
storage/            SQLite (private files, transactions, versioned migrations) + ScanRepository (parameterised SQL only)
dashboard/          PACKAGED Streamlit UI (src/codeguard/dashboard/app.py, shipped in the wheel) calling the same Orchestrator /
                    reporting / patching functions; guard.py = loopback-binding decision logic. The top-level dashboard/app.py is a
                    thin launcher for source checkouts. `codeguard dashboard` validates the host, then runs the packaged file.
```

## Data flow of one scan

1. `Orchestrator._discover` → file list (+ changed-line ranges for `--diff/--staged`). Exclusions and skips are recorded.
2. For each file: `read_source` (size-capped, binary-rejecting) → `FileContext` (AST for Python).
3. Deterministic analyzers run → static findings (`source=static`).
4. If AI is enabled and the model is ready: `chunk_lines` → prompt (code fenced with a per-request random nonce, secrets
   redacted) → local model → **strict JSON validation** → findings (`source=ai`). File path, excerpt and line mapping are
   supplied by CodeGuard, never by the model. Suggested patches are kept only if their `original_code` exists exactly once at
   the reported lines (and Python still parses).
5. `classify` (AI severity is capped by confidence) → `dedupe` (static wins; overlapping same-category findings merged) → sort.
6. Reporting redacts secrets at export time.

## Design decisions

* **Stdlib-only engine.** The brief suggested Pydantic; the engine instead uses dataclasses + explicit validators so a
  privacy tool has no third-party runtime dependencies (smaller supply-chain surface). Only the CLI needs `typer` + `rich`.
* **Sequential inference.** One local model already saturates CPU/RAM; parallel requests would not help on typical hardware.
* **Bounded retries.** Malformed model output is retried at most `max_retries` times; repeated provider failures trip a
  circuit breaker (`max_consecutive_ai_failures`) and the scan continues statically.
* **Untrusted input everywhere.** Scanned text and model output are data: validated, escaped for terminal/dashboard rendering.
