import { describe, expect, it } from "vitest";
import { readThemePreference, resolveTheme, THEME_STORAGE_KEY } from "./theme";

describe("theme preference", () => {
  it("resolves system preference and explicit light or dark choices", () => {
    expect(resolveTheme("system", true)).toBe("dark");
    expect(resolveTheme("system", false)).toBe("light");
    expect(resolveTheme("light", true)).toBe("light");
    expect(resolveTheme("dark", false)).toBe("dark");
  });

  it("restores only recognized visual preferences", () => {
    expect(readThemePreference({ getItem: () => "light" })).toBe("light");
    expect(readThemePreference({ getItem: () => "dark" })).toBe("dark");
    expect(readThemePreference({ getItem: () => "session-token" })).toBe("system");
    expect(THEME_STORAGE_KEY).toBe("codeguard.theme");
  });
});
