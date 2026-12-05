import { Monitor, Moon, Sun } from "lucide-react";
import type { ThemePreference } from "../theme";

export function ThemeSelector({ value, onChange }: { value: ThemePreference; onChange: (theme: ThemePreference) => void }) {
  const Icon = value === "light" ? Sun : value === "dark" ? Moon : Monitor;
  return (
    <label className="theme-picker">
      <Icon size={13} aria-hidden="true" />
      <span>THEME</span>
      <select aria-label="Theme" value={value} onChange={(event) => onChange(event.target.value as ThemePreference)}>
        <option value="system">System</option>
        <option value="light">Light</option>
        <option value="dark">Dark</option>
      </select>
    </label>
  );
}
