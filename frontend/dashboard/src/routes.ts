export type Page =
  | "security"
  | "performance"
  | "overview"
  | "scans"
  | "findings"
  | "fixes"
  | "reports"
  | "models"
  | "settings"
  | "scan-detail"
  | "finding-detail";

export interface DashboardRoute {
  page: Page;
  resourceId?: string;
}

const staticRoutes: Record<string, Page> = {
  "/": "overview",
  "/security": "security",
  "/performance": "performance",
  "/scans": "scans",
  "/findings": "findings",
  "/fixes": "fixes",
  "/reports": "reports",
  "/models": "models",
  "/settings": "settings",
};

export function parseDashboardPath(pathname: string): DashboardRoute {
  const normalized = pathname.length > 1 ? pathname.replace(/\/+$/, "") : pathname;
  const staticPage = staticRoutes[normalized];
  if (staticPage) return { page: staticPage };

  const scanMatch = normalized.match(/^\/scans\/([^/]+)$/);
  if (scanMatch) return { page: "scan-detail", resourceId: decodePathSegment(scanMatch[1]) };

  const findingMatch = normalized.match(/^\/findings\/([^/]+)$/);
  if (findingMatch) return { page: "finding-detail", resourceId: decodePathSegment(findingMatch[1]) };

  return { page: "overview" };
}

export function pathForPage(page: Page): string {
  const paths: Partial<Record<Page, string>> = {
    overview: "/",
    security: "/security",
    performance: "/performance",
    scans: "/scans",
    findings: "/findings",
    fixes: "/fixes",
    reports: "/reports",
    models: "/models",
    settings: "/settings",
  };
  return paths[page] ?? "/";
}

export function scanDetailPath(scanId: string): string {
  return `/scans/${encodeURIComponent(scanId)}`;
}

export function findingDetailPath(findingId: string): string {
  return `/findings/${encodeURIComponent(findingId)}`;
}

function decodePathSegment(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}
