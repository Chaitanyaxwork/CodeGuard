import type { BackendHealthResult, LocalConnectionSettings } from "./types";

const IPV4_LOOPBACK = /^127(?:\.\d{1,3}){3}$/;
const API_PREFIX = "/api/v1";
const OPENAPI_PATH = `${API_PREFIX}/openapi.json`;
const TIMEOUT_MS = 4500;

const requiredOperations: Array<[string, string]> = [
  ["/health", "get"],
  ["/session/bootstrap", "post"],
  ["/system/status", "get"],
  ["/models", "get"],
  ["/scans", "get"],
  ["/scans", "post"],
  ["/scans", "delete"],
  ["/scans/{scan_id}", "get"],
  ["/scans/{scan_id}", "delete"],
  ["/scans/{scan_id}/cancel", "post"],
  ["/scans/{scan_id}/events", "get"],
  ["/scans/{scan_id}/events/poll", "get"],
  ["/scans/{scan_id}/findings", "get"],
  ["/findings/{finding_id}", "get"],
  ["/fixes/preview", "post"],
  ["/fixes/apply", "post"],
  ["/scans/{scan_id}/report", "get"],
  ["/settings", "get"],
  ["/settings", "patch"],
];

function isLoopbackHost(hostname: string): boolean {
  const normalized = hostname.toLowerCase().replace(/^\[|\]$/g, "");
  if (normalized === "localhost" || normalized === "::1") return true;
  if (!IPV4_LOOPBACK.test(normalized)) return false;
  return normalized.split(".").every((part) => Number(part) >= 0 && Number(part) <= 255);
}

export function validateLocalSettings(settings: LocalConnectionSettings): URL {
  let base: URL;
  try {
    base = new URL(settings.baseUrl);
  } catch {
    throw new Error("Enter a valid local backend URL.");
  }

  if (base.protocol !== "http:" && base.protocol !== "https:") {
    throw new Error("The backend URL must use HTTP or HTTPS on loopback.");
  }
  if (!isLoopbackHost(base.hostname)) {
    throw new Error("CodeGuard only allows loopback hosts: localhost, 127.x.x.x, or ::1.");
  }
  if (base.username || base.password || base.pathname !== "/" || base.search || base.hash) {
    throw new Error("Enter an origin only; use the separate health-path field for a path.");
  }
  if (!settings.healthPath.startsWith("/") || settings.healthPath.startsWith("//") || /[?#\\]/.test(settings.healthPath)) {
    throw new Error("Health path must be a same-origin absolute path, such as /api/v1/health.");
  }

  const endpoint = new URL(settings.healthPath, base);
  if (endpoint.origin !== base.origin || endpoint.username || endpoint.password) {
    throw new Error("Health path must stay on the configured loopback origin.");
  }
  return endpoint;
}

function fetchLocalJson(url: URL, signal: AbortSignal): Promise<Response> {
  return fetch(url, {
    method: "GET",
    headers: { Accept: "application/json" },
    signal,
    cache: "no-store",
    credentials: "omit",
    mode: "cors",
    redirect: "error",
    referrerPolicy: "no-referrer",
  });
}

async function fetchWithTimeout(url: URL): Promise<Response> {
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    return await fetchLocalJson(url, controller.signal);
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") {
      throw new Error("The local endpoint did not respond within 4.5 seconds.");
    }
    throw error;
  } finally {
    globalThis.clearTimeout(timer);
  }
}

async function readJson(response: Response): Promise<unknown> {
  try {
    return await response.json();
  } catch {
    throw new Error("The local endpoint returned invalid JSON.");
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isStartingPayload(value: unknown): boolean {
  return isRecord(value) && (value.status === "starting" || value.ready === false);
}

function validateHealthPayload(value: unknown): string | null {
  if (!isRecord(value)) return "Health response must be a JSON object.";
  if (value.status !== "ok") return 'Health response status must be "ok".';
  if (typeof value.version !== "string" || value.version.trim() === "") return "Health response is missing a version string.";
  if (value.api !== "v1") return 'Health response api must equal "v1".';
  if (value.ready !== true) return "Health response must report ready=true.";
  return null;
}

function normalizeApiPath(path: string): string {
  return path.startsWith(`${API_PREFIX}/`) ? path.slice(API_PREFIX.length) : path;
}

export function findMissingOperations(document: unknown): string[] {
  if (!isRecord(document) || !isRecord(document.paths)) return ["OpenAPI document has no paths object."];
  const paths = document.paths;
  return requiredOperations
    .filter(([path, method]) => {
      const normalizedExpected = normalizeApiPath(path);
      const entry = Object.entries(paths).find(([candidate]) => normalizeApiPath(candidate) === normalizedExpected)?.[1];
      return !isRecord(entry) || !Object.prototype.hasOwnProperty.call(entry, method);
    })
    .map(([path, method]) => `${method.toUpperCase()} ${API_PREFIX}${normalizeApiPath(path)}`);
}

/** Validates the supplied health payload and route inventory using read-only loopback GETs. */
export async function checkLocalBackend(settings: LocalConnectionSettings): Promise<BackendHealthResult> {
  const healthEndpoint = validateLocalSettings(settings);
  let healthResponse: Response;
  try {
    healthResponse = await fetchWithTimeout(healthEndpoint);
  } catch (error) {
    throw new Error(error instanceof Error && error.message.includes("4.5 seconds")
      ? error.message
      : "No usable response from that local endpoint. Check that the backend is running and allows this dashboard origin.");
  }

  let healthPayload: unknown;
  try {
    healthPayload = await readJson(healthResponse);
  } catch {
    return {
      status: "reachable-unverified",
      httpStatus: healthResponse.status,
      message: "A local endpoint replied, but its health response was not valid JSON; API compatibility is unverified.",
    };
  }

  if (isStartingPayload(healthPayload)) {
    return {
      status: "backend-starting",
      httpStatus: healthResponse.status,
      message: "The local backend reports that it is still starting. Compatibility has not been checked yet.",
    };
  }

  if (!healthResponse.ok) {
    return {
      status: "reachable-unverified",
      httpStatus: healthResponse.status,
      message: `A local endpoint replied with HTTP ${healthResponse.status}. Health and API compatibility are unverified.`,
    };
  }

  const healthProblem = validateHealthPayload(healthPayload);
  if (healthProblem) {
    return {
      status: "reachable-unverified",
      httpStatus: healthResponse.status,
      message: `${healthProblem} API compatibility is unverified.`,
    };
  }

  const baseUrl = new URL(settings.baseUrl);
  const openApiEndpoint = new URL(OPENAPI_PATH, baseUrl);
  let openApiResponse: Response;
  try {
    openApiResponse = await fetchWithTimeout(openApiEndpoint);
  } catch (error) {
    return {
      status: "reachable-unverified",
      httpStatus: healthResponse.status,
      message: error instanceof Error && error.message.includes("4.5 seconds")
        ? "Health is valid, but the OpenAPI route check timed out. Compatibility is unverified."
        : "Health is valid, but the OpenAPI document could not be reached. Compatibility is unverified.",
    };
  }

  if (!openApiResponse.ok) {
    return {
      status: "reachable-unverified",
      httpStatus: healthResponse.status,
      message: `Health is valid, but OpenAPI returned HTTP ${openApiResponse.status}. Compatibility is unverified.`,
    };
  }

  let openApiDocument: unknown;
  try {
    openApiDocument = await readJson(openApiResponse);
  } catch {
    return {
      status: "reachable-unverified",
      httpStatus: healthResponse.status,
      message: "Health is valid, but the OpenAPI document is not valid JSON. Compatibility is unverified.",
    };
  }

  const missing = findMissingOperations(openApiDocument);
  if (missing.length > 0) {
    const summary = missing.slice(0, 3).join(", ");
    const suffix = missing.length > 3 ? `, and ${missing.length - 3} more` : "";
    return {
      status: "reachable-unverified",
      httpStatus: healthResponse.status,
      message: `Health is valid, but ${missing.length} expected API operation(s) are missing: ${summary}${suffix}.`,
    };
  }

  return {
    status: "connected",
    httpStatus: healthResponse.status,
    message: "Health payload is valid and all expected API routes are present in OpenAPI. This verifies compatibility metadata only; scan and other operations are not implemented in this frontend-only package.",
  };
}
