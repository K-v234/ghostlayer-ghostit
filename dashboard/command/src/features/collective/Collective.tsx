import { roundState } from "../../lib/rounds";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { ago } from "../../lib/format";
import type { FlOverview } from "../../lib/types";
import { Empty, Panel, QueryState, Tag } from "../../components/ui";

export function Collective() {
  const q = useQuery({ queryKey: ["fl"], queryFn: () => api<FlOverview>("/api/v2/fl/overview"), staleTime: 30_000, refetchInterval: 30_000 });
  const d = q.data;
  return (
    <div className="grid">
      <Panel title="Models" aside={<span className="muted">signed versions</span>}>
        <QueryState q={q}>
          {d?.models.length ? <ul className="list">{d.models.map((m) => (
            <li key={m.model_version}><strong>v{m.model_version}</strong> <Tag>{m.sha}…</Tag> <span className="muted">reference {m.reference_version} · {m.round_id == null ? "initial model" : `round ${m.round_id}`} · {ago(m.created_at)}</span></li>
          ))}</ul> : <Empty>No model yet.</Empty>}
        </QueryState>
      </Panel>
      <Panel title="Training rounds">
        <QueryState q={q}>
          {d?.rounds.length ? <ul className="list">{d.rounds.map((r) => (
            <li key={r.round_id}><strong>Round {r.round_id}</strong> <Tag tone={roundState(r).tone}>{roundState(r).label}</Tag>
              <span className="muted"> {r.updates} of at least {r.min_clients} updates{r.new_version ? ` → v${r.new_version}` : ""}{r.privacy ? ` · privacy: ${r.privacy}` : ""} · {ago(r.opened_at)}</span>
              {r.reason && <div className="clip muted">{r.reason}</div>}</li>
          ))}</ul> : <Empty>No rounds have run.</Empty>}
        </QueryState>
      </Panel>
      <Panel title="Participants and update attestations">
        <QueryState q={q}>
          {d?.clients.length ? <ul className="list">{d.clients.map((c) => (
            <li key={c.client_id}><strong>{c.client_id}</strong> <Tag tone={c.status === "active" ? "ok" : "bad"}>{c.status}</Tag> <span className="muted">tenant {c.tenant_id}</span>
              <div className="muted">{d.attestations.filter((a) => a.client_id === c.client_id).slice(0, 3).map((a) => `round ${a.round_id}: ${a.n_samples} windows, trust ${a.trust == null ? "–" : a.trust.toFixed(2)}, sig ${a.sig}…`).join(" · ") || "no updates"}</div></li>
          ))}</ul> : <Empty>No participants enrolled.</Empty>}
        </QueryState>
      </Panel>
      <Panel title="Privacy ledger and refusals">
        <QueryState q={q}>
          {d?.privacy.length ? <ul className="list">{d.privacy.map((p) => (
            <li key={p.round_id}>Round {p.round_id} <Tag>{p.mode}</Tag> <span className="muted">ε {p.epsilon.toFixed(2)} · cohort {p.cohort} · cumulative ε {p.cumulative_epsilon.toFixed(2)}</span></li>
          ))}</ul> : <Empty>No privacy spend yet (rounds in benchmark mode spend none).</Empty>}
          {d?.refusals.length ? <ul className="list">{d.refusals.map((r, i) => <li key={i}><Tag tone="bad">{r.event}</Tag> <strong>{r.client_id ?? "–"}</strong> <span className="muted">{r.why ?? ""} · {ago(r.at)}</span></li>)}</ul> : <p className="muted note">No refused or mismatched updates.</p>}
          <p className="muted note">Local-versus-global model quality is not shown yet: evaluation results are not stored by the service.</p>
        </QueryState>
      </Panel>
    </div>
  );
}
