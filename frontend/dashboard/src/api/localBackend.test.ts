import { afterEach, describe, expect, it, vi } from "vitest";
import { checkLocalBackend, findMissingOperations, validateLocalSettings } from "./localBackend";

const settings = { baseUrl: "http://127.0.0.1:8765", healthPath: "/api/v1/health" };
const healthPayload = { status: "ok", version: "0.1.0", api: "v1", ready: true };
const compatibleOpenApi = {
  openapi: "3.1.0",
  paths: {
    "/api/v1/health": { get: {} },
    "/api/v1/session/bootstrap": { post: {} },
    "/api/v1/system/status": { get: {} },
    "/api/v1/models": { get: {} },
    "/api/v1/scans": { get: {}, post: {}, delete: {} },
    "/api/v1/scans/{scan_id}": { get: {}, delete: {} },
    "/api/v1/scans/{scan_id}/cancel": { post: {} },
    "/api/v1/scans/{scan_id}/events": { get: {} },
    "/api/v1/scans/{scan_id}/events/poll": { get: {} },
    "/api/v1/scans/{scan_id}/findings": { get: {} },
    "/api/v1/findings/{finding_id}": { get: {} },
    "/api/v1/fixes/preview": { post: {} },
    "/api/v1/fixes/apply": { post: {} },
    "/api/v1/scans/{scan_id}/report": { get: {} },
    "/api/v1/settings": { get: {}, patch: {} },
  },
};

function jsonResponse(body: unknown, status = 200): Response {
  return {
    status,
    ok: status >= 200 && status < 300,
    json: vi.fn().mockResolvedValue(body),
  } as unknown as Response;
}

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe("local backend compatibility boundary", () => {
  it("accepts loopback and rejects public, LAN, credentialed, and malformed hosts", () => {
    expect(validateLocalSettings({ baseUrl: "http://localhost:8765", healthPath: "/health" }).hostname).toBe("localhost");
    expect(validateLocalSettings({ baseUrl: "https://[::1]:8765", healthPath: "/health" }).hostname).toBe("[::1]");
    for (const baseUrl of ["https://example.com", "http://192.168.1.8:8765", "http://127.0.0.256:8765", "http://user:pass@localhost:8765"]) {
      expect(() => validateLocalSettings({ baseUrl, healthPath: "/health" })).toThrow();
    }
  });

  it("rejects a health path that can escape to a different origin", () => {
    expect(() => validateLocalSettings({ baseUrl: "http://localhost:8765", healthPath: "//example.com/health" })).toThrow();
    expect(() => validateLocalSettings({ baseUrl: "http://localhost:8765", healthPath: "/health?next=https://example.com" })).toThrow();
  });

  it("requires every documented operation in the OpenAPI route inventory", () => {
    expect(findMissingOperations(compatibleOpenApi)).toEqual([]);
    const missing = findMissingOperations({ paths: { "/health": { get: {} } } });
    expect(missing).toContain("POST /api/v1/session/bootstrap");
    expect(missing).toContain("PATCH /api/v1/settings");
  });

  it("validates the supplied health payload and OpenAPI while sending tokenless no-store GETs", async () => {
    const fetchMock = vi.fn()
      .mockResolvedValueOnce(jsonResponse(healthPayload))
      .mockResolvedValueOnce(jsonResponse(compatibleOpenApi));
    vi.stubGlobal("fetch", fetchMock);

    const result = await checkLocalBackend(settings);
    expect(result.status).toBe("connected");
    expect(result.httpStatus).toBe(200);
    expect(result.message).toMatch(/compatibility metadata only/i);
    expect(fetchMock).toHaveBeenCalledTimes(2);

    const first = fetchMock.mock.calls[0] as [RequestInfo | URL, RequestInit];
    const second = fetchMock.mock.calls[1] as [RequestInfo | URL, RequestInit];
    expect(new URL(String(first[0])).href).toBe("http://127.0.0.1:8765/api/v1/health");
    expect(new URL(String(second[0])).href).toBe("http://127.0.0.1:8765/api/v1/openapi.json");
    for (const [, init] of [first, second]) {
      expect(init.method).toBe("GET");
      expect(init.cache).toBe("no-store");
      expect(init.credentials).toBe("omit");
      expect(init.redirect).toBe("error");
      expect(init.body).toBeUndefined();
      const headers = new Headers(init.headers);
      expect(headers.get("accept")).toBe("application/json");
      expect(headers.has("authorization")).toBe(false);
      expect(headers.has("x-codeguard-token")).toBe(false);
    }
  });

  it("reports a reachable but incompatible health payload without checking routes", async () => {
    const fetchMock = vi.fn().mockResolvedValue(jsonResponse({ status: "ok", version: "0.1.0", api: "v2", ready: true }));
    vi.stubGlobal("fetch", fetchMock);
    const result = await checkLocalBackend(settings);
    expect(result.status).toBe("reachable-unverified");
    expect(result.message).toContain('api must equal "v1"');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("does not call an endpoint compatible when routes are missing", async () => {
    vi.stubGlobal("fetch", vi.fn()
      .mockResolvedValueOnce(jsonResponse(healthPayload))
      .mockResolvedValueOnce(jsonResponse({ paths: { "/health": { get: {} } } })));
    const result = await checkLocalBackend(settings);
    expect(result.status).toBe("reachable-unverified");
    expect(result.message).toContain("expected API operation(s) are missing");
  });

  it("marks a backend-reported not-ready state as starting", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ status: "starting", ready: false }, 503)));
    const result = await checkLocalBackend(settings);
    expect(result.status).toBe("backend-starting");
    expect(result.httpStatus).toBe(503);
  });

  it("treats invalid JSON as reachable but unverified", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ status: 200, ok: true, json: vi.fn().mockRejectedValue(new SyntaxError("invalid")) } as unknown as Response));
    const result = await checkLocalBackend(settings);
    expect(result.status).toBe("reachable-unverified");
    expect(result.message).toMatch(/not valid JSON/i);
  });

  it("reports HTTP failure as reachable but not compatible", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue(jsonResponse({ error: "unavailable" }, 503)));
    const result = await checkLocalBackend(settings);
    expect(result.status).toBe("reachable-unverified");
    expect(result.httpStatus).toBe(503);
  });

  it("aborts a stalled health request after the timeout", async () => {
    vi.useFakeTimers();
    const fetchMock = vi.fn((_input: RequestInfo | URL, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")), { once: true });
    }));
    vi.stubGlobal("fetch", fetchMock);
    const pending = checkLocalBackend(settings);
    const rejection = expect(pending).rejects.toThrow(/4\.5 seconds/);
    await vi.advanceTimersByTimeAsync(4600);
    await rejection;
  });
});
