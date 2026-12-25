import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { ago } from "../../lib/format";
import type { Breach, ComplianceOverview, Consent, ErasureRec, Me } from "../../lib/types";
import { Banner, Empty, Panel, QueryState, Tag } from "../../components/ui";
import { Provenance } from "./Provenance";

const consentTone = (s: Consent["state"]) => (s === "active" ? "ok" : "warn") as "ok" | "warn";
const breachTone = (s: Breach["status"]) => (s === "notified" ? "ok" : s === "overdue" ? "bad" : s === "due_soon" ? "warn" : "neutral") as "ok" | "bad" | "warn" | "neutral";
const left = (b: Breach) => {
  if (b.status === "notified") return `notified ${ago(b.notified_at)}`;
  const h = Math.abs(b.seconds_left) / 3600;
  const t = h >= 48 ? `${Math.round(h / 24)} days` : h >= 1 ? `${Math.round(h)} hours` : `${Math.max(1, Math.round(h * 60))} minutes`;
  return b.seconds_left < 0 ? `${t} overdue` : `${t} left`;
};

const STORES: [keyof NonNullable<ErasureRec["detail"]>, string][] = [["postgres", "PostgreSQL"], ["clickhouse", "ClickHouse"], ["legacy_events", "old events store"]];

function Stores({ e }: { e: ErasureRec }) {
  const d = e.detail;
  if (!d || !Object.keys(d).length) return null;
  return (
    <div className="muted">
      {STORES.map(([k, label]) => { const r = d[k] as { status: string; reason?: string } | undefined; return r ? <span key={k}><Tag tone={r.status === "done" ? "ok" : r.status === "failed" ? "bad" : "neutral"}>{label}: {r.status.replace("_", " ")}</Tag>{r.reason ? ` ${r.reason}` : ""} </span> : null; })}
      {d.not_covered?.length ? <details><summary>Not covered by this erasure</summary><ul>{d.not_covered.map((x) => <li key={x}>{x}</li>)}</ul></details> : null}
    </div>
  );
}

export function Trust() {
  // Watches the user the shell already loaded; enabled: false means this page never fetches it (and adds no request of its own).
  const me = useQuery({ queryKey: ["me"], queryFn: () => api<Me>("/api/v2/me"), enabled: false });
  const operator = me.data?.role === "operator";
  const q = useQuery({ queryKey: ["compliance"], queryFn: () => api<ComplianceOverview>("/api/v2/compliance/overview"), staleTime: 30_000, refetchInterval: 60_000, enabled: !operator });
  const d = q.data;
  return (
    <div className="grid">
      {operator ? (
        <Panel title="Tenant compliance records"><Empty>Breach, consent and erasure records belong to a customer and are shown to that customer's own users. Operators request and approve erasures in the Operator workspace.</Empty></Panel>
      ) : (<>
      {d?.breaches.some((b) => b.status === "overdue") && <Banner tone="bad" title="A breach notification is overdue">Notify the regulator and the affected people now; the deadline has passed.</Banner>}
      {d?.breaches.some((b) => b.status === "due_soon") && !d?.breaches.some((b) => b.status === "overdue") && <Banner tone="warn" title="A breach notification is due soon">Check the deadline in the list below.</Banner>}
      <Panel wide title="Breach notifications" aside={<span className="muted">{d ? Object.entries(d.breach_counts).map(([k, v]) => `${v} ${k.replace("_", " ")}`).join(" · ") || "none" : ""}</span>}>
        <QueryState q={q}>
          {d?.breaches.length ? (
            <ul className="list">{d.breaches.map((b) => (
              <li key={b.breach_id}><Tag tone={breachTone(b.status)}>{b.status.replace("_", " ")}</Tag> <strong>{b.severity}</strong> · {b.summary}
                <div className="muted">{b.customer_id} · incident {b.incident_id} · detected {ago(b.detected_at)} · {left(b)} · DPO {b.dpo_email}</div></li>
            ))}</ul>
          ) : <Empty>No breach records.</Empty>}
        </QueryState>
      </Panel>
      <Panel title="Consent">
        <QueryState q={q}>
          {d?.consents.length ? (
            <ul className="list">{d.consents.map((c) => (
              <li key={`${c.customer_id}/${c.entity}/${c.purpose}`}><Tag tone={consentTone(c.state)}>{c.state}</Tag> <strong>{c.purpose}</strong> <span className="muted">· {c.entity} · {c.customer_id} · granted {ago(c.granted_at)}{c.revoked_at ? ` · revoked ${ago(c.revoked_at)}` : ""}{c.expires_at && c.state === "active" ? ` · expires ${new Date(c.expires_at).toLocaleDateString()}` : ""}</span></li>
            ))}</ul>
          ) : <Empty>No consent records.</Empty>}
        </QueryState>
      </Panel>
      <Panel title="Erasure requests">
        <QueryState q={q}>
          {d?.erasures.length ? (
            <ul className="list">{d.erasures.map((e) => (
              <li key={e.erasure_id}><Tag tone={e.status === "complete" ? "ok" : e.status === "failed" ? "bad" : "warn"}>{e.status}</Tag> {e.customer_id} <span className="muted">· requested {ago(e.requested_at)} · {e.rows_deleted} rows removed</span><Stores e={e} /></li>
            ))}</ul>
          ) : <Empty>No erasure requests.</Empty>}
          {d?.known_gaps.map((g) => <p key={g} className="muted note" role="note">{g}</p>)}
        </QueryState>
      </Panel>
      </>)}
      <Provenance />
    </div>
  );
}
