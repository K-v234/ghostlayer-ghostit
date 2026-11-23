import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { ago } from "../../lib/format";
import type { HealingOverview, Recovery } from "../../lib/types";
import { Empty, Panel, QueryState, Tag } from "../../components/ui";

const tone = (s: string) => (s === "committed" ? "ok" : ["rolled_back", "aborted", "interrupted", "escalated", "isolated"].includes(s) ? "bad" : "warn") as "ok" | "bad" | "warn";

function Stages({ r }: { r: Recovery }) {
  if (!r.stages?.length) return <span className="muted">no stages recorded</span>;
  return <ol className="stages">{r.stages.map((s, i) => <li key={i}><Tag tone={s.ok === false ? "bad" : s.ok ? "ok" : "neutral"}>{s.name}</Tag></li>)}</ol>;
}

export function Defence() {
  const q = useQuery({ queryKey: ["healing"], queryFn: () => api<HealingOverview>("/api/v2/healing/overview"), staleTime: 10_000, refetchInterval: 15_000 });
  const d = q.data;
  return (
    <div className="grid">
      <Panel title="Awaiting approval" aside={<span className="muted">{d?.awaiting_approval.length ?? 0}</span>}>
        <QueryState q={q}>
          {d?.awaiting_approval.length ? (
            <ul className="list">{d.awaiting_approval.map((r) => <li key={r.recovery_id}><strong>{r.resource}</strong> <Tag tone="warn">{r.capsule_id ?? "no capsule"}</Tag><div className="muted">{ago(r.started_at)} · {r.reason}</div></li>)}</ul>
          ) : <Empty>Nothing is waiting for a human decision.</Empty>}
          <p className="muted note">Approving or rejecting a repair is not enabled in this version: decisions go through the signed command channel, which needs its own review.</p>
        </QueryState>
      </Panel>
      <Panel title="Healing history">
        <QueryState q={q}>
          {d?.recoveries.length ? (
            <ul className="list">
              {d.recoveries.map((r) => (
                <li key={r.recovery_id}>
                  <div><strong>{r.resource}</strong> <Tag tone={tone(r.state)}>{r.state}</Tag> {r.simulated && <Tag>simulated</Tag>} <span className="muted">{r.capsule_id ? `${r.capsule_id}@${r.capsule_version}` : "no capsule"} · attempt {r.attempt}</span></div>
                  <Stages r={r} />
                  <div className="muted">{r.tenant_id} · started {ago(r.started_at)}{r.time_to_recovery_s != null && ` · recovered in ${r.time_to_recovery_s.toFixed(1)}s`}{r.reason && ` · ${r.reason}`}</div>
                </li>
              ))}
            </ul>
          ) : <Empty>No repairs have run.</Empty>}
        </QueryState>
      </Panel>
      <Panel title="Capsules and circuit breakers">
        <QueryState q={q}>
          {d?.capsules.length ? (
            <ul className="list">{d.capsules.map((c) => {
              const b = d.breakers.find((x) => x.capsule_id === c.capsule_id);
              return <li key={`${c.capsule_id}@${c.version}`}><strong>{c.capsule_id}</strong> <span className="muted">v{c.version}</span> {c.revoked && <Tag tone="bad">revoked</Tag>} {b && <Tag tone={b.state === "open" ? "bad" : "ok"}>breaker {b.state}{b.failures ? ` (${b.failures} failures)` : ""}</Tag>}</li>;
            })}</ul>
          ) : <Empty>No capsules published.</Empty>}
        </QueryState>
      </Panel>
    </div>
  );
}
