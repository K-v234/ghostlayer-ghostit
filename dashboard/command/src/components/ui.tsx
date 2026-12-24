import type { ReactNode } from "react";
import { sevClass } from "../lib/format";

export const Sev = ({ s }: { s: string }) => <span className={`badge ${sevClass(s)}`}>{s}</span>;
export const Tag = ({ children, tone = "neutral" }: { children: ReactNode; tone?: "neutral" | "ok" | "bad" | "warn" }) => <span className={`tag tag-${tone}`}>{children}</span>;

export function Panel({ title, aside, children, wide }: { title: string; aside?: ReactNode; children: ReactNode; wide?: boolean }) {
  return (
    <section className={wide ? "panel wide" : "panel"}>
      <header className="panel-head"><h2>{title}</h2>{aside && <div className="panel-aside">{aside}</div>}</header>
      <div className="panel-body">{children}</div>
    </section>
  );
}
export const Empty = ({ children }: { children: ReactNode }) => <p className="empty">{children}</p>;
export const Stat = ({ label, value, tone }: { label: string; value: ReactNode; tone?: string }) => (
  <div className={`stat ${tone ?? ""}`}><div className="stat-value">{value}</div><div className="stat-label">{label}</div></div>
);
export function QueryState({ q, children }: { q: { isLoading: boolean; error: unknown }; children: ReactNode }) {
  if (q.isLoading) return <div role="status" aria-busy="true"><span className="sr-only">Loading…</span><div className="skeleton" aria-hidden><i /><i /><i /></div></div>;
  if (q.error) return <p className="empty error" role="alert">{(q.error as Error).message || "Request failed"}</p>;
  return <>{children}</>;
}
