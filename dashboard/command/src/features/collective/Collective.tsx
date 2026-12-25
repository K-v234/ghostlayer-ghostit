import { roundState } from "../../lib/rounds";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { ago } from "../../lib/format";
import type { FlOverview } from "../../lib/types";
import { Empty, Panel, QueryState, Stat, Strip, Tag } from "../../components/ui";

export function Collective() {
  const q = useQuery({ queryKey: ["fl"], queryFn: () => api<FlOverview>("/api/v2/fl/overview"), staleTime: 30_000, refetchInterval: 30_000 });
  const d = q.data;
  const latest = d?.rounds[0];
  const eps = d?.privacy.length ? Math.max(...d.privacy.map((x) => x.cumulative_epsilon)) : 0;
  return (
    <div className="grid">
      <Strip>
        <Stat label="participants" value={String(d?.clients.filter((c) => c.status === "active").length ?? 0)} />
        <Stat label="model versions" value={String(d?.models.length ?? 0)} />
        <Stat label="latest round" value={latest ? `#${latest.round_id}` : "–"} />
        <Stat label="privacy spent (ε)" value={eps.toFixed(2)} />
        <Stat label="refused updates" value={String(d?.refusals.length ?? 0)} tone={d?.refusals.length ? "warn" : ""} />
      </Strip>
      <Panel title="Models" aside={<span className="muted">signed versions</span>}>
        <QueryState q={q}>
          {d?.models.length ? <div className="tablewrap"><table className="data"><thead><tr><th>Version</th><th>Fingerprint</th><th>Source</th><th>Created</th></tr></thead>
            <tbody>{d.models.map((m) => (
              <tr key={m.model_version}><td><strong>v{m.model_version}</strong></td><td><Tag>{m.sha}…</Tag></td>
                <td className="muted">reference {m.reference_version} · {m.round_id == null ? "initial model" : `round ${m.round_id}`}</td><td className="when-line">{ago(m.created_at)}</td></tr>
            ))}</tbody></table></div> : <Empty>No model yet.</Empty>}
        </QueryState>
      </Panel>
      <Panel title="Training rounds">
        <QueryState q={q}>
          {d?.rounds.length ? <ul className="list">{d.rounds.map((r) => (
            <li key={r.round_id}><div className="rec"><div className="what"><strong>Round {r.round_id}</strong> <Tag tone={roundState(r).tone}>{roundState(r).label}</Tag></div><div className="when">{ago(r.opened_at)}</div>
              <div className="sub">{r.updates} of at least {r.min_clients} updates{r.new_version ? ` → v${r.new_version}` : ""}{r.privacy ? ` · privacy: ${r.privacy}` : ""}</div></div>
              {r.reason && <div className="muted">{r.reason}</div>}</li>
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
          {d?.privacy.length ? <div className="tablewrap"><table className="data"><thead><tr><th>Round</th><th>Mode</th><th className="num">ε</th><th className="num">Cohort</th><th className="num">Total ε</th></tr></thead>
            <tbody>{d.privacy.map((p) => <tr key={p.round_id}><td>Round {p.round_id}</td><td><Tag>{p.mode}</Tag></td><td className="num">{p.epsilon.toFixed(2)}</td><td className="num">{p.cohort}</td><td className="num">{p.cumulative_epsilon.toFixed(2)}</td></tr>)}</tbody></table></div>
            : <Empty>No privacy spend yet (rounds in benchmark mode spend none).</Empty>}
          {d?.refusals.length ? <><h3>Refused updates</h3><ul className="list">{d.refusals.map((r, i) => <li key={i}><Tag tone="bad">{r.event}</Tag> <strong>{r.client_id ?? "–"}</strong> <span className="muted">{r.why ?? ""} · {ago(r.at)}</span></li>)}</ul></> : null}
          <p className="muted note">Local-versus-global model quality is not shown yet: evaluation results are not stored by the service.</p>
        </QueryState>
      </Panel>
    </div>
  );
}
