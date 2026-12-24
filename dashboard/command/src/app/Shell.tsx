import { useEffect, useMemo, useState } from "react";
import { NavLink, Outlet, useLocation } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../lib/api";
import { openStream } from "../lib/sse";
import type { Me } from "../lib/types";
import { useLive, useSession } from "../stores/session";
import type { StreamStatus } from "../stores/session";
import { useTheme } from "../lib/theme";
import { icons } from "../components/icons";
import { Palette, type Dest } from "../components/Palette";
import { ErrorBoundary } from "../components/ErrorBoundary";

/** The live feed is tenant-scoped (the server refuses operators with 403), so only tenant users open it. */
export const wantsTenantStream = (role?: string) => role !== undefined && role !== "operator";

export function liveLabel(status: StreamStatus, operator: boolean): { dot: string; text: string } {
  if (operator) return { dot: "closed", text: "Operator view" };
  return { dot: status, text: status === "live" ? "Live" : status === "connecting" ? "Connecting" : status === "reconnecting" ? "Reconnecting" : "Offline" };
}

export const WORKSPACES = [
  { to: "/operator", label: "Operator", group: "Platform", icon: "operator", operatorOnly: true },
  { to: "/", label: "Command Centre", group: "Monitor", icon: "command", end: true, tenantOnly: true },
  { to: "/investigation", label: "Investigation Studio", group: "Monitor", icon: "investigate", tenantOnly: true },
  { to: "/response", label: "Response Desk", group: "Respond", icon: "response", tenantOnly: true },
  { to: "/deception", label: "Deception Operations", group: "Respond", icon: "deception", tenantOnly: true },
  { to: "/endpoints", label: "Endpoint Intelligence", group: "Intelligence", icon: "endpoints", tenantOnly: true },
  { to: "/defence", label: "Autonomous Defence", group: "Intelligence", icon: "defence" },
  { to: "/neuromorphic", label: "Neuromorphic Intelligence", group: "Intelligence", icon: "neuro", tenantOnly: true },
  { to: "/collective", label: "Collective Intelligence", group: "Platform", icon: "collective", operatorOnly: true },
  { to: "/trust", label: "Trust and Quantum Security", group: "Trust", icon: "trust" },
];

export function useLiveChannel(enabled = true) {
  const qc = useQueryClient();
  const setToken = useSession((s) => s.setToken);
  useEffect(() => {
    if (!enabled) return;
    let pending = false;
    const refresh = () => {                                    // one refresh per burst, not one per alert
      if (pending) return;
      pending = true;
      setTimeout(() => { pending = false; void qc.invalidateQueries({ queryKey: ["alerts"] }); void qc.invalidateQueries({ queryKey: ["stats"] }); }, 2000);
    };
    const close = openStream({
      token: () => useSession.getState().token,
      lastSeq: () => useLive.getState().lastSeq,
      onEvent: (e) => { useLive.getState().push(e); refresh(); },
      onStatus: (s) => useLive.getState().setStatus(s),
      onAuthLost: () => setToken(null),
    });
    return () => { close(); useLive.getState().reset(); };
  }, [qc, setToken, enabled]);
}

const THEME_LABEL = { system: "Theme: follows your device", light: "Theme: light", dark: "Theme: dark" } as const;
const THEME_ICON = { system: "auto", light: "sun", dark: "moon" } as const;

export function Shell() {
  const setToken = useSession((s) => s.setToken);
  const status = useLive((s) => s.status);
  const me = useQuery({ queryKey: ["me"], queryFn: () => api<Me>("/api/v2/me"), staleTime: 5 * 60_000 });
  useLiveChannel(wantsTenantStream(me.data?.role));
  const operator = me.data?.role === "operator";
  const lbl = liveLabel(status, operator);
  const logout = async () => { try { await api("/api/auth/logout", { method: "POST" }); } catch { /* token already invalid */ } setToken(null); };
  const visible = useMemo(() => WORKSPACES.filter((w) => (!w.operatorOnly || operator) && !(w.tenantOnly && operator)), [operator]);
  const groups = useMemo(() => {
    const g: { name: string; items: typeof visible }[] = [];
    for (const w of visible) { const hit = g.find((x) => x.name === w.group); if (hit) hit.items.push(w); else g.push({ name: w.group, items: [w] }); }
    return g;
  }, [visible]);
  const dests: Dest[] = visible.map((w) => ({ to: w.to, label: w.label, group: w.group, icon: w.icon }));
  const loc = useLocation();
  const here = visible.find((w) => (w.end ? loc.pathname === w.to : loc.pathname.startsWith(w.to) && w.to !== "/")) ?? visible.find((w) => w.to === "/");
  const [pal, setPal] = useState(false);
  const theme = useTheme((t) => t.theme);
  const cycle = useTheme((t) => t.cycle);
  useEffect(() => {
    const k = (e: KeyboardEvent) => { if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); setPal((v) => !v); } };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, []);
  useEffect(() => { document.title = here ? `${here.label} · Ghost Command` : "Ghost Command"; }, [here]);
  return (
    <div className="shell">
      <a className="skip" href="#main">Skip to content</a>
      <nav aria-label="Workspaces">
        <div className="brand">Ghost Command</div>
        {groups.map((g) => (
          <div className="nav-group" key={g.name}>
            <div className="nav-group-name">{g.name}</div>
            {g.items.map((w) => (
              <NavLink key={w.to} to={w.to} end={w.end} className={({ isActive }) => (isActive ? "active" : "")}>{icons[w.icon]}<span>{w.label}</span></NavLink>
            ))}
          </div>
        ))}
        <div className="nav-foot">
          <div className="who"><span className="avatar" aria-hidden>{(me.data?.username ?? "?").slice(0, 1).toUpperCase()}</span>
            <div><div className="who-name">{me.data?.username ?? ""}</div><div className="muted">{me.data ? (operator ? "operator" : me.data.tenant) : ""}</div></div></div>
          <button className="link signout" onClick={logout}>{icons.out}<span>Sign out</span></button>
        </div>
      </nav>
      <div className="stage">
        <header className="topbar">
          <h1 className="page-title">{here?.label ?? "Ghost Command"}</h1>
          <div className="topbar-tools">
            <button className="palette-btn" onClick={() => setPal(true)} aria-keyshortcuts="Control+K">{icons.search}<span>Jump to…</span><kbd aria-hidden>Ctrl K</kbd></button>
            <span className={`live-chip live-${lbl.dot}`}><span className={`dot dot-${lbl.dot}`} aria-hidden /> <span role="status">{lbl.text}</span></span>
            <button className="icon-btn" onClick={cycle} aria-label={THEME_LABEL[theme]} title={THEME_LABEL[theme]}>{icons[THEME_ICON[theme]]}</button>
          </div>
        </header>
        <main id="main" tabIndex={-1}><ErrorBoundary resetKey={loc.pathname}><Outlet /></ErrorBoundary></main>
      </div>
      <Palette dests={dests} open={pal} onClose={() => setPal(false)} />
    </div>
  );
}
