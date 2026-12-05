# CodeGuard local API (v1)

A REST + Server-Sent-Events API for the web frontend. It runs **only on your machine** (default
`http://127.0.0.1:8765`), uses **no accounts and no cloud services**, and exposes the same scanning engine as the CLI.

```bash
pip install -e ".[api]"
codeguard serve --allow-root ~/projects --dev          # --dev allows the Vite dev origins; see FRONTEND_INTEGRATION.md
```

Real example responses for everything below are in [`docs/api-examples/`](api-examples/) (generated from the real
service layer; a test keeps them in sync with the contract).

## Security model — read this first

| Defence | What it does |
|---|---|
| Loopback only | `--host` accepts `127.0.0.1`, `localhost`, `::1` only. `0.0.0.0`, LAN/public IPs and names are rejected at startup; there is no override. |
| Host-header check | Requests must be addressed to `127.0.0.1:<port>`, `localhost:<port>` or `[::1]:<port>` (blocks DNS rebinding) → otherwise `421 host_not_allowed`. |
| Exact-origin CORS | Only the served origin and the exact `--dev-origin`s are allowed. Never `*`. A disallowed `Origin` is refused outright (`403 origin_not_allowed`), including preflights. No cookies, no credentialed CORS. |
| CSRF defence for every mutating call | `POST/PUT/PATCH/DELETE` need **all** of: a valid per-launch token (`X-CodeGuard-Token`), `Content-Type: application/json` when a body is sent, and no `Sec-Fetch-Site: cross-site`. CORS alone is not treated as CSRF protection. |
| Token bootstrap | `POST /api/v1/session/bootstrap` with header `X-CodeGuard-Client: <anything>` returns a short-lived token (default 30 min, in memory only, never persisted). The custom header forces a CORS preflight, which disallowed origins cannot pass. |
| Authorised roots | Scans (and the fixes/context derived from them) can only touch directories under the `--allow-root`s given at launch (default: your home directory, never `/`). Paths with a symlink in **any** component are refused. |
| No arbitrary file access | There is no endpoint that takes a file path to read or write. File content is only ever reached through a finding id, bounded to a few lines around it, and only if the file still matches the hash recorded at scan time. |
| Fix safety | Previews never modify files. Applying needs `"confirm": true`, a single-use unexpired plan, re-validation (directory/file identity + SHA-256), a private `0600` backup, an atomic descriptor-relative write and rollback on failure. There is no way to run a verification command through the API. |
| Limits | Request bodies ≤ 1 MB; `page_size` ≤ 200; ≤ 50 exclude patterns; bounded queue (429 `queue_full`). |
| Responses | `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'` on API responses, `X-Request-ID` on everything. The Swagger/ReDoc pages are **disabled** (they load scripts from a CDN); the schema is at `/api/v1/openapi.json`. |

**What this does not protect against:** any process running as you on the same machine can call the API (exactly as it
could run the `codeguard` CLI or read your files). The token defends against *web pages*, not against local malware.

## Conventions

* Base path `/api/v1`. JSON in, JSON out (`application/json`). Timestamps are UTC ISO-8601 (`2026-01-01T12:00:00Z`).
* **One error format** for every failure (also 404/405/422/500):

```json
{"error": {"code": "target_not_authorized", "message": "…", "details": {"field": "target_path"}, "request_id": "3f9c2a7e1b4d5a60"}}
```

`request_id` equals the `X-Request-ID` response header and appears in the backend log. Error messages never echo
submitted values or source code.

| HTTP | `error.code` (examples) |
|---|---|
| 401 | `invalid_token` |
| 403 | `origin_not_allowed`, `cross_site_request`, `client_header_required`, `target_not_authorized`, `cors_preflight_rejected` |
| 404 | `scan_not_found`, `finding_not_found`, `plan_not_found`, `target_not_found`, `route_not_found` |
| 405 | `method_not_allowed` |
| 409 | `scan_not_finished`, `scan_already_running`, `scan_running`, `scan_already_finished`, `stale_plan`, `patch_rejected`, `scan_not_in_memory` |
| 413 / 415 | `payload_too_large` / `unsupported_media_type` |
| 421 | `host_not_allowed` |
| 422 | `validation_error`, `symlink_not_allowed`, `not_a_git_repository`, `ai_unavailable`, `model_not_installed`, `unsupported_setting`, `confirmation_required`, `no_suggested_patch` |
| 429 | `queue_full` |

## Endpoints

### Session
`POST /session/bootstrap` — header `X-CodeGuard-Client` required → [`session_bootstrap.json`](api-examples/session_bootstrap.json).
Send the token as `X-CodeGuard-Token` on every mutating request. When it expires (401 `invalid_token`) call bootstrap again.

### Health — `GET /health` → [`health.json`](api-examples/health.json)
`status` is `ok` when the backend is ready (`ready: true`), `starting` otherwise.

### System — `GET /system/status` → [`system_status.json`](api-examples/system_status.json)
Python/OS/CodeGuard versions, Ollama status, the selected runtime and model, `filesystem_safety` (the active safety mode),
and `hardware`. Hardware fields are `null`/empty when they **cannot be detected** (e.g. memory-available on non-Linux,
GPUs unless `nvidia-smi` answers); nothing is guessed.

### Models — `GET /models` → [`models.json`](api-examples/models.json)
Locally installed models plus the selected one. The selected model is listed with `available: false` when it is not
installed. **CodeGuard never downloads models**; `setup_instructions` tells the user what to run.

### Scans
* `POST /scans` → **202** [`scan_created.json`](api-examples/scan_created.json) + `Location` header.

```json
{"target_path": "/Users/user/projects/example", "mode": "full", "ai_enabled": true, "model": "qwen2.5-coder:3b", "exclude_patterns": []}
```
`mode`: `full` | `git_diff` (unstaged changes) | `git_staged`. `target_path` must be absolute, symlink-free and inside an
authorised root (for git modes the repository root must be too). `ai_enabled` defaults to the saved setting.
If AI is requested but the local model/runtime is unavailable the request **fails with 422** (`ai_unavailable` /
`model_not_installed`) — it never silently degrades to static-only or to a cloud service.
* `GET /scans?limit=50&offset=0` → [`scan_list.json`](api-examples/scan_list.json) (newest first).
* `GET /scans/{scan_id}` → [`scan_completed.json`](api-examples/scan_completed.json).
* `POST /scans/{scan_id}/cancel` — cooperative: takes effect at the next file/model-chunk boundary (an in-flight model
  request cannot be aborted safely).
* `DELETE /scans/{scan_id}` → 204 (finished scans only). `DELETE /scans` → `{"deleted": n}` (clears finished history).

**States:** `queued → initializing → scanning → analyzing → generating_findings → completed`, or `failed` / `cancelled`.
(`analyzing` appears only when AI is enabled.)

**Progress is real.** `progress = {"percent", "completed_units", "total_units", "unit": "files"}` counts files whose
analysis has *finished* out of files discovered. `percent` is `null` until the total is known, never reaches 100 before
`completed`, and is never interpolated or faked. Within a file, AI chunk progress is reported in events only.

### Progress events — `GET /scans/{scan_id}/events` (SSE)
`Content-Type: text/event-stream`. Resume after a disconnect with the `Last-Event-ID` header (or `?after=<seq>`);
`EventSource` does this automatically. Comment lines (`: keep-alive`) are sent every 10 s. The stream ends after the
terminal event. Frame format ([`sse_stream.txt`](api-examples/sse_stream.txt)):

```
id: 7
event: scan.static_progress
data: {"seq":7,"type":"scan.static_progress","scan_id":"sc_…","timestamp":"…","stage":"scanning","data":{"files_completed":3,"files_total":6,"file":"a.py"}}
```

| `event` | `data` |
|---|---|
| `scan.stage` | `{status}` — every state change |
| `scan.started` | `{mode, ai_enabled, model}` |
| `scan.files_discovered` | `{files_discovered}` |
| `scan.static_progress` | `{files_completed, files_total, file}` (throttled to ~10/s) |
| `scan.ai_progress` | `{file, chunk, chunks_in_file}` (throttled) |
| `scan.findings_generated` | `{findings_count, severity_counts}` |
| `scan.completed` / `scan.failed` / `scan.cancelled` | `{status, findings_count, files_scanned, files_discovered, errors, warnings_count}` |
| `scan.snapshot` | current scan object, sent first if a reconnecting client missed dropped progress events |

The log is bounded (2000 events): old *progress* events are dropped first, never lifecycle events. For scans from a
previous backend run the stream replays a single terminal event with `"replayed_from_history": true`.

**Polling fallback:** `GET /scans/{scan_id}/events/poll?after=<seq>` → `{events, last_seq, status, missed_events}`
([`events_poll.json`](api-examples/events_poll.json)), or simply poll `GET /scans/{scan_id}`.

### Findings
`GET /scans/{scan_id}/findings` (only after the scan finished, else 409 `scan_not_finished`) → [`findings_page.json`](api-examples/findings_page.json).

| Query | Meaning |
|---|---|
| `severity` (repeatable) | `CRITICAL HIGH MEDIUM LOW INFO` (case-insensitive) |
| `category` (repeatable) | `Bug Security Performance Maintainability "Edge Case"` (also `edge_case`) |
| `source` (repeatable) | `static` `ai` |
| `file` | substring of the file path |
| `min_confidence`, `max_confidence` | 0–1 |
| `q` | text search in title, explanation, file path and rule id (literal match) |
| `page`, `page_size` | 1-based; `page_size` ≤ 200. Sorted by severity, file, line. |

`GET /findings/{finding_id}` → [`finding_detail.json`](api-examples/finding_detail.json): the finding plus `context`
(`source: "live_file"` with ±5 redacted lines read from the authorised scan root, or `"stored_excerpt"` with
`stale`/`note` explaining why live lines are unavailable, e.g. the file changed since the scan).

**Finding object**

| Field | Notes |
|---|---|
| `id` | `"<scan_id>~<finding>"`, unique across scans |
| `severity`, `category`, `category_id` | `category` is the display label (`"Security"`), `category_id` the machine value (`security`, `edge_case`, …) |
| `source` | `static` (deterministic rule) or `ai` (local model) |
| `evidence_type` | `static_pattern`, `static_dataflow` (heuristic single-function data flow) or `ai_assessment` |
| `language` | the file's detected language |
| `file_path`, `start_line`, `end_line` | path relative to the scan root; lines are 1-based and always come from the real file (never invented by the model) |
| `code_excerpt` | ≤ 12 lines, secrets redacted |
| `confidence`, `confidence_kind` | see below |
| `assessment` | plain-language statement of what kind of claim this is |
| `has_suggested_patch`, `suggested_patch` | `suggested_patch` is only populated by `GET /findings/{id}` while the scan result is still in memory; the history never stores patch bodies |

**Confidence.** `confidence_kind: "rule_estimate"` — the rule author's estimate (0–1) that the flagged construct is a real
problem in typical code; heuristic, not calibrated. `"model_self_report"` — the local model's own number; **not calibrated and
not a probability**. AI severities are capped by confidence. **No finding is ever "confirmed"**: static findings are
pattern matches, AI findings are unverified opinions; neither proves exploitability.

### Fixes
1. `POST /fixes/preview` `{"scan_id", "finding_id"}` → [`fix_preview.json`](api-examples/fix_preview.json). **Never modifies a file.**
   `validation.status`: `valid` (a `plan_id` and diff are returned; the plan expires in 15 min), `stale` (the file no longer
   matches), `invalid` (the patch cannot be applied safely). Needs the scan result in memory (recent scans), else 409 `scan_not_in_memory`.
2. `POST /fixes/apply` `{"plan_id", "confirm": true}` → [`fix_applied.json`](api-examples/fix_applied.json).
   `confirm` must be exactly `true` (else 422 `confirmation_required`; the plan is *not* consumed). Plans are single-use.
   Result fields are **actual outcomes**: `applied`, `verification`, `rolled_back` (post-write check failed and the original was
   restored), `backup_created`. A stale plan is 409 `stale_plan` and nothing is written.

### Reports — `GET /scans/{scan_id}/report?format=json|markdown|sarif`
A download (`Content-Disposition: attachment; filename="codeguard-<scan_id>.<ext>"`; types `application/json`,
`text/markdown`, `application/sarif+json`). Secrets are redacted and paths are relative to the scan root. Reports for scans
from a previous backend run are rebuilt from the stored (redacted) records and omit patch bodies.

### Settings — `GET /settings` → [`settings.json`](api-examples/settings.json), `PATCH /settings`
Updatable: `model`, `ai_enabled_default`, `num_ctx`, `chunk_max_lines`, `inference_timeout_s`, `max_file_bytes`,
`exclude_patterns`, `history_limit` (listed in `supported_updates`, validated and range-checked). Anything else — bind
address, authorised roots, the model endpoint, CORS origins — is fixed at launch and rejected with 422
`unsupported_setting`. Failed updates change nothing.

## What is stored locally
See [PRIVACY.md](PRIVACY.md#local-database): scan metadata, redacted finding records (≤12-line excerpts), the settings
above. Never source files, never patch bodies, never secrets, never tokens.

## Integrated explorer extensions

`GET /scans/{scan_id}/findings` also accepts `language` (exact identifier, max 50 characters) and
`sort` (`severity`, `file`, `confidence`, or `title`). Filtering and stable sorting occur before pagination.
Unsupported sorting is rejected with 422. Language values are bound SQL parameters. `ScanCreateRequest`
uses strict Pydantic validation: `ai_enabled` must be a JSON boolean or null, not a string or integer.
