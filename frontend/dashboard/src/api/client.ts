import type { HealthResponse, SessionResponse, ScanOut, ScanList, EventsPoll } from './generated';
export const API = '/api/v1';
export class ApiError extends Error {
  constructor(public status: number, public code: string, message: string, public details: Record<string, unknown> = {}, public requestId = '') { super(message); }
}
let session: SessionResponse | undefined;
let pendingSession: Promise<SessionResponse> | undefined;
export function resetSession() { session = undefined; pendingSession = undefined; }
async function errorResponse(r: Response) {
  const e = (await r.json().catch(() => ({}))).error ?? {};
  return new ApiError(r.status, e.code ?? 'http_error', e.message ?? r.statusText, e.details, e.request_id);
}
async function bootstrap() {
  if (session && Date.parse(session.expires_at) - 30_000 > Date.now()) return session;
  if (!pendingSession) pendingSession = (async () => {
    const r = await fetch(`${API}/session/bootstrap`, { method: 'POST', headers: { 'X-CodeGuard-Client': 'codeguard-web' }, cache: 'no-store' });
    if (!r.ok) throw await errorResponse(r);
    const data = await r.json() as SessionResponse;
    if (data.header !== 'X-CodeGuard-Token' || !data.token || !Number.isFinite(Date.parse(data.expires_at))) throw new Error('Unsupported session contract.');
    session = data; return data;
  })().finally(() => { pendingSession = undefined; });
  return pendingSession;
}
export async function request(path: string, init: RequestInit & { json?: unknown } = {}, retried = false): Promise<Response> {
  if (!path.startsWith('/') || path.startsWith('//')) throw new Error('API paths must be relative.');
  const { json, ...options } = init;
  const method = (options.method ?? 'GET').toUpperCase();
  const headers = new Headers(options.headers);
  if (method !== 'GET' && method !== 'HEAD') { const t = await bootstrap(); headers.set(t.header, t.token); }
  if (json !== undefined) headers.set('Content-Type', 'application/json');
  const r = await fetch(API + path, { ...options, method, headers, body: json !== undefined ? JSON.stringify(json) : options.body, cache: 'no-store' });
  if (r.status === 401 && !retried && method !== 'GET' && method !== 'HEAD') { session = undefined; return request(path, init, true); }
  if (!r.ok) throw await errorResponse(r);
  return r;
}
export async function api<T>(path: string, init: RequestInit & { json?: unknown } = {}): Promise<T> {
  const r = await request(path, init); return r.status === 204 ? undefined as T : r.json();
}
export async function health(signal?: AbortSignal) {
  const h = await api<HealthResponse>('/health', { signal });
  if (h.api !== 'v1' || typeof h.version !== 'string' || !h.version || typeof h.ready !== 'boolean' || !['ok', 'starting'].includes(h.status)) throw new Error('Incompatible CodeGuard API health response.');
  if (!h.ready || h.status !== 'ok') throw new Error('Backend is starting. Try again shortly.');
  return h;
}
export async function allScans(signal?: AbortSignal) {
  const items: ScanOut[] = [];
  let page: ScanList;
  do { page = await api<ScanList>(`/scans?limit=200&offset=${items.length}`, { signal }); items.push(...page.items); } while (items.length < page.total && page.items.length);
  return items;
}
export const terminal = (status: string) => ['completed','failed','cancelled'].includes(status);
export const eventTypes = ['scan.stage','scan.started','scan.files_discovered','scan.static_progress','scan.ai_progress','scan.findings_generated','scan.completed','scan.failed','scan.cancelled','scan.snapshot'];
export interface ScanEvent { seq: number; type: string; scan_id: string; timestamp: string; stage: string; data: Record<string, unknown> }
// Native EventSource reconnects with Last-Event-ID. Poll while disconnected; refresh authoritative snapshots.
export function watchScan(id: string, onScan: (scan: ScanOut) => void, onMode: (mode: string) => void, onError: (error: unknown) => void) {
  const controller = new AbortController(); let closed = false, busy = false, seq = 0, disconnected = true;
  let stream: EventSource | undefined; let timer: ReturnType<typeof setInterval> | undefined;
  const stop = () => { closed = true; controller.abort(); stream?.close(); if (timer) clearInterval(timer); };
  const refresh = async () => {
    if (closed || busy) return; busy = true;
    try {
      if (disconnected) { const p = await api<EventsPoll>(`/scans/${encodeURIComponent(id)}/events/poll?after=${seq}`, { signal: controller.signal }); seq = Math.max(seq, p.last_seq); }
      const s = await api<ScanOut>(`/scans/${encodeURIComponent(id)}`, { signal: controller.signal });
      if (!closed) { onScan(s); if (terminal(s.status)) { onMode('Finished'); stop(); } }
    } catch (e) { if (!closed) onError(e); } finally { busy = false; }
  };
  if (typeof EventSource !== 'undefined') {
    stream = new EventSource(`${API}/scans/${encodeURIComponent(id)}/events`);
    stream.onopen = () => { disconnected = false; onMode('Live events'); };
    stream.onerror = () => { disconnected = true; onMode('Reconnecting · polling'); void refresh(); };
    eventTypes.forEach(type => stream!.addEventListener(type, event => {
      try { const e = JSON.parse((event as MessageEvent).data) as ScanEvent; seq = Math.max(seq, e.seq || 0); void refresh(); } catch { onError(new Error('Invalid progress event; polling the scan.')); disconnected = true; }
    }));
  } else onMode('Polling');
  timer = setInterval(() => void refresh(), 2000); void refresh(); return stop;
}
export async function downloadReport(id: string, format: 'json' | 'markdown' | 'sarif') {
  const r = await request(`/scans/${encodeURIComponent(id)}/report?format=${format}`);
  const blob = await r.blob(); const url = URL.createObjectURL(blob); const a = document.createElement('a');
  a.href = url; a.download = `codeguard-${id}.${format === 'markdown' ? 'md' : format}`;
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000);
}
