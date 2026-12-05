import { describe, expect, it } from "vitest";
import { findingDetailPath, parseDashboardPath, pathForPage, scanDetailPath } from "./routes";

describe("dashboard routes", () => {
  it("maps the primary pages to stable paths", () => {
    expect(parseDashboardPath("/")).toEqual({ page: "overview" });
    expect(parseDashboardPath("/settings")).toEqual({ page: "settings" });
    expect(parseDashboardPath("/reports/")).toEqual({ page: "reports" });
    expect(pathForPage("scans")).toBe("/scans");
  });

  it("parses resource detail routes and safely decodes IDs", () => {
    expect(parseDashboardPath("/scans/scan-17")).toEqual({ page: "scan-detail", resourceId: "scan-17" });
    expect(parseDashboardPath("/findings/finding%2F17")).toEqual({ page: "finding-detail", resourceId: "finding/17" });
    expect(scanDetailPath("scan 17")).toBe("/scans/scan%2017");
    expect(findingDetailPath("finding 17")).toBe("/findings/finding%2017");
  });

  it("falls back to overview for unknown paths", () => {
    expect(parseDashboardPath("/not-a-page")).toEqual({ page: "overview" });
  });
});
