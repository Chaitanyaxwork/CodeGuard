# API contract

The authoritative endpoint and security documentation is [backend/docs/API.md](../backend/docs/API.md). Pydantic schemas are in `backend/src/codeguard/api/schemas.py`; real service examples are in `backend/docs/api-examples/`.

Integration additions to `GET /api/v1/scans/{scan_id}/findings`:
- `language`: exact language identifier, at most 50 characters; uses a bound SQL parameter.
- `sort`: `severity` (default), `file`, `confidence` (descending), or `title` (case insensitive). Stable file/line/id tie breakers are applied before pagination. Invalid sort values return 422.

Session bootstrap uses `X-CodeGuard-Client: codeguard-web`, then the returned `X-CodeGuard-Token` header on mutations. The client keeps tokens only in memory, refreshes 30 seconds early on the next mutation, coalesces concurrent bootstraps, and retries an authentication rejection once. It does not retry network-failed mutations because their outcome may be ambiguous.

SSE event names are taken from the backend contract. Native EventSource reconnects with Last-Event-ID; while disconnected, `/events/poll?after=N` and scan snapshots provide fallback. The client also reconciles snapshots every two seconds while active, closes streams on terminal server status and aborts reads on unmount. A 100% file count alone never makes a scan complete.
