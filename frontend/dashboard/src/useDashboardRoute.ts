import { useEffect, useState } from "react";
import { parseDashboardPath, pathForPage, type DashboardRoute, type Page } from "./routes";

export function useDashboardRoute() {
  const [route, setRoute] = useState<DashboardRoute>(() => parseDashboardPath(window.location.pathname));

  useEffect(() => {
    const onPopState = () => setRoute(parseDashboardPath(window.location.pathname));
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  const goToPath = (path: string) => {
    if (window.location.pathname !== path) window.history.pushState({}, "", path);
    setRoute(parseDashboardPath(path));
  };

  const goToPage = (page: Page) => goToPath(pathForPage(page));

  return { route, goToPath, goToPage };
}
