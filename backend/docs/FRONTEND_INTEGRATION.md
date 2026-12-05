# Frontend integration (React + TypeScript + Vite)

The backend contract is in [API.md](API.md); real example payloads are in [`api-examples/`](api-examples/).

The integrated release validation results are recorded in `../../docs/VALIDATION.md`.

## 1. Run the backend for development

```bash
pip install -e ".[api]"
codeguard serve --dev --allow-root ~/projects        # http://127.0.0.1:8765 ; allows http://localhost:5173 and http://127.0.0.1:5173
# a different dev origin:  codeguard serve --dev-origin http://localhost:3000 --allow-root ~/projects
```

Only exact loopback origins with an explicit port are accepted (`*`, other hosts and paths are rejected at startup).
`--allow-root` is the *only* place the user authorises which directories can be scanned; the UI cannot widen it.
`--port N` changes the API port.

## 2. Talk to it from Vite

**Option A — call the API directly** (verified path; CORS is enabled for the allow-listed dev origin):

```ts
export const API = "http://127.0.0.1:8765/api/v1";
```

> Use `127.0.0.1` or `localhost` consistently. The `Host` header must be one of our loopback names *with the port*, and the page's
> origin must be the one you allowed (`localhost:5173` ≠ `127.0.0.1:5173`).

**Option B — Vite proxy** (the browser talks to `localhost:5173` only). It needs `changeOrigin: true`, otherwise the forwarded
`Host: localhost:5173` is rejected with `421 host_not_allowed` (the DNS-rebinding defence working as intended). The browser's `Origin`
header is forwarded unchanged, so `http://localhost:5173` must still be an allowed dev origin (`--dev`). *This setup has not been tested
here; Option A is the verified path.*

```ts
export default defineConfig({
  server: { proxy: { "/api": { target: "http://127.0.0.1:8765", changeOrigin: true } } },
});
```

## 3. A minimal typed client

```ts
type Json = Record<string, unknown>;
export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public details: Json, public requestId: string) { super(message); }
}

let token: { value: string; expiresAt: number } | null = null;

async function bootstrap(): Promise<string> {
  const r = await fetch(`${API}/session/bootstrap`, { method: "POST", headers: { "X-CodeGuard-Client": "codeguard-web" } });
  if (!r.ok) throw await toError(r);
  const j = await r.json();
  token = { value: j.token, expiresAt: Date.parse(j.expires_at) - 30_000 };   // refresh 30 s early
  return token.value;
}

async function toError(r: Response): Promise<ApiError> {
  const e = (await r.json().catch(() => ({ error: {} }))).error ?? {};
  return new ApiError(r.status, e.code ?? "http_error", e.message ?? r.statusText, e.details ?? {}, e.request_id ?? "");
}

export async function api<T>(path: string, init: RequestInit & { json?: unknown } = {}, retried = false): Promise<T> {
  const method = (init.method ?? "GET").toUpperCase();
  const headers = new Headers(init.headers);
  if (method !== "GET") {
    if (!token || token.expiresAt < Date.now()) await bootstrap();
    headers.set("X-CodeGuard-Token", token!.value);
  }
  if (init.json !== undefined) { headers.set("Content-Type", "application/json"); init.body = JSON.stringify(init.json); }
  const r = await fetch(`${API}${path}`, { ...init, method, headers });
  if (r.status === 401 && !retried && method !== "GET") { token = null; return api<T>(path, init, true); }   // token expired
  if (!r.ok) throw await toError(r);
  return r.status === 204 ? (undefined as T) : r.json();
}

// start a scan, then follow it
const { scan_id } = await api<{ scan_id: string }>("/scans", { method: "POST", json: { target_path: "/Users/me/projects/app", ai_enabled: false } });
const es = new EventSource(`${API}/scans/${scan_id}/events`);           // GET: no token needed; auto-resumes with Last-Event-ID
for (const t of ["scan.stage", "scan.static_progress", "scan.ai_progress", "scan.completed", "scan.failed", "scan.cancelled"])
  es.addEventListener(t, (ev) => handle(JSON.parse((ev as MessageEvent).data)));
// close `es` on a terminal event; if EventSource is unavailable poll GET /scans/{id} or /scans/{id}/events/poll?after=<seq>
```

Notes for the UI:
* Show `progress.percent` only when it is not `null`; show `current_file` and `status` for context. Do not animate a fake bar.
* Always render `confidence` together with `confidence_kind`, and the finding's `assessment` text — AI findings are opinions, not facts.
  Never label a finding "confirmed".
* A fix flow is **preview → show `unified_diff` → explicit user click → apply with `confirm: true`**. Handle `validation.status` of `stale`/`invalid`
  and the 409 `stale_plan` by offering to re-scan. After applying, show `rolled_back` and `verification`, not an assumed success.
* 422 `ai_unavailable` / `model_not_installed` carry `details.setup_instructions` (e.g. `ollama pull …`). Show them; the app never installs models.

## 4. Production: serve the built UI from the backend (same origin)

```bash
npm run build                                          # → dist/ (contains index.html and assets/)
codeguard serve --allow-root ~/projects --frontend-dir ./dist     # UI and API both at http://127.0.0.1:8765
```
Same origin means no CORS at all. `/assets/*` is served with long-lived caching, everything else falls back to `index.html`
(client-side routing), `/api/...` typos return JSON 404s, symlinks and path traversal are refused, and a strict
`Content-Security-Policy` (`default-src 'self'`) is applied — so the built app must not load scripts, styles or fonts from other
origins (no CDNs, no Google Fonts, no analytics) and must not rely on inline scripts. To ship the UI inside the Python package,
copy `dist/*` to `src/codeguard/api/static/` before building the wheel; it is then served by default.

## 5. Typical problems

| Symptom | Cause |
|---|---|
| `421 host_not_allowed` | Request was addressed to something other than `127.0.0.1:<port>` / `localhost:<port>` / `[::1]:<port>` (proxy without `changeOrigin`, wrong port, LAN IP). |
| `403 origin_not_allowed` | The page's origin is not the served origin or a `--dev-origin` (also `http` vs `https`, `localhost` vs `127.0.0.1`, a different port). |
| `401 invalid_token` | Missing/expired token — call `POST /session/bootstrap` (with `X-CodeGuard-Client`) and retry. |
| `415 unsupported_media_type` | A body was sent without `Content-Type: application/json`. |
| `403 target_not_authorized` | The directory is outside the `--allow-root`s the backend was started with. |
| `422 symlink_not_allowed` | The path passes through a symlink; send the real path. |
