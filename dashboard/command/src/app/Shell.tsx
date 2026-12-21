import { useEffect } from "react";
import { NavLink, Outlet } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../lib/api";
import { openStream } from "../lib/sse";
import type { Me } from "../lib/types";
import { useLive, useSession } from "../stores/session";
import type { StreamStatus } from "../stores/session";

/** The live feed is tenant-scoped (the server refuses operators with 403), so only tenant users open it. */
export const wantsTenantStream = (role?: string) => role !== undefined && role !== "operator";

export function liveLabel(status: StreamStatus, operator: boolean): { dot: string; text: string } {
  if (operator) return { dot: "closed", text: "Operator view" };
  return { dot: status, text: status === "live" ? "Live" : status === "connecting" ? "Connecting" : status === "reconnecting" ? "Reconnecting" : "Offline" };
}

export const WORKSPACES = [
  { to: "/operator", label: "Operator", operatorOnly: true },
  { to: "/", label: "Command Centre", end: true, tenantOnly: true },
  { to: "/investigation", label: "Investigation Studio", tenantOnly: true },
  { to: "/response", label: "Response Desk", tenantOnly: true },
  { to: "/endpoints", label: "Endpoint Intelligence", tenantOnly: true },
  { to: "/deception", label: "Deception Operations", tenantOnly: true },
  { to: "/defence", label: "Autonomous Defence" },
  { to: "/collective", label: "Collective Intelligence", operatorOnly: true },
  { to: "/neuromorphic", label: "Neuromorphic Intelligence", tenantOnly: true },
  { to: "/trust", label: "Trust and Quantum Security" },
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

export function Shell() {
  const setToken = useSession((s) => s.setToken);
  const status = useLive((s) => s.status);
  const me = useQuery({ queryKey: ["me"], queryFn: () => api<Me>("/api/v2/me"), staleTime: 5 * 60_000 });
  useLiveChannel(wantsTenantStream(me.data?.role));
  const lbl = liveLabel(status, me.data?.role === "operator");
  const logout = async () => { try { await api("/api/auth/logout", { method: "POST" }); } catch { /* token already invalid */ } setToken(null); };
  return (
    <div className="shell">
      <nav aria-label="Workspaces">
        <div className="brand">Ghost Command</div>
        {WORKSPACES.filter((w) => (!w.operatorOnly || me.data?.role === "operator") && !(w.tenantOnly && me.data?.role === "operator")).map((w) => (
          <NavLink key={w.to} to={w.to} end={w.end} className={({ isActive }) => (isActive ? "active" : "")}>{w.label}</NavLink>
        ))}
        <div className="nav-foot">
          <span className={`dot dot-${lbl.dot}`} aria-hidden /> <span role="status">{lbl.text}</span>
          <div className="muted">{me.data ? `${me.data.username} · ${me.data.role === "operator" ? "operator" : me.data.tenant}` : ""}</div>
          <button className="link" onClick={logout}>Sign out</button>
        </div>
      </nav>
      <main><Outlet /></main>
    </div>
  );
}
