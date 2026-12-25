import { create } from "zustand";

export type ThemeChoice = "system" | "light" | "dark";
const KEY = "ghostcommand.theme";      // a display preference only: no token or tenant data is stored here
const valid = (v: unknown): v is ThemeChoice => v === "system" || v === "light" || v === "dark";
const read = (): ThemeChoice => { try { const v = localStorage.getItem(KEY); return valid(v) ? v : "system"; } catch { return "system"; } };
const write = (t: ThemeChoice) => { try { localStorage.setItem(KEY, t); } catch { /* storage unavailable: applies for this tab only */ } };

/** "system" removes the attribute so the stylesheet follows prefers-color-scheme. */
export function applyTheme(t: ThemeChoice, root: HTMLElement = document.documentElement) {
  if (t === "system") root.removeAttribute("data-theme"); else root.setAttribute("data-theme", t);
}
export const nextTheme = (t: ThemeChoice): ThemeChoice => (t === "system" ? "light" : t === "light" ? "dark" : "system");

interface ThemeState { theme: ThemeChoice; set: (t: ThemeChoice) => void; cycle: () => void }
export const useTheme = create<ThemeState>((set, get) => ({
  theme: read(),
  set: (theme) => { write(theme); applyTheme(theme); set({ theme }); },
  cycle: () => get().set(nextTheme(get().theme)),
}));
export const initTheme = () => applyTheme(useTheme.getState().theme);
