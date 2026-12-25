import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { ago } from "../../lib/format";
import type { HealingOverview, Me, Recovery } from "../../lib/types";
import { Empty, Panel, QueryState, Stat, Strip, Tag } from "../../components/ui";

const tone = (s: string) => (s === "committed" ? "ok" : ["rolled_back", "aborted", "interrupted", "escalated", "isolated"].includes(s) ? "bad" : "warn") as "ok" | "bad" | "warn";

function Stages({ r }: { r: Recovery }) {
  if (!r.stages?.length) return <span className="muted">no stages recorded</span>;
  return <ol className="track" aria-label="Stages">{r.stages.map((s, i) => <li key={i}><span className={`step ${s.ok === false ? "bad" : s.ok ? "ok" : ""}`}>{s.name}</span></li>)}</ol>;
}

function Decide({ r }: { r: Recovery }) {
  const qc = useQueryClient();
  const [pending, setPending] = useState<"approve" | "reject" | null>(null);
  const m = useMutation({
    mutationFn: (decision: "approve" | "reject") => api(`/api/v2/healing/recoveries/${r.recovery_id}/decision`, { method: "POST", body: JSON.stringify({ decision }) }),
    onSettled: () => { setPending(null); qc.invalidateQueries({ queryKey: ["healing"] }); },
  });
  if (pending) return (
    <span className="actions">Confirm {pending} for <strong>{r.resource}</strong>?{" "}
      <button onClick={() => m.mutate(pending)} disabled={m.isPending}>Yes, {pending}</button>{" "}<button className="link" onClick={() => setPending(null)}>Cancel</button></span>
  );
  return (
    <span className="actions">
      <button onClick={() => setPending("approve")}>Approve</button>{" "}<button className="link" onClick={() => setPending("reject")}>Reject</button>
      {m.isError && <span role="alert" className="muted"> {(m.error as Error).message}</span>}
    </span>
  );
}

export function Defence() {
  const me = useQuery({ queryKey: ["me"], queryFn: () => api<Me>("/api/v2/me"), staleTime: 5 * 60_000 });
  const q = useQuery({ queryKey: ["healing"], queryFn: () => api<HealingOverview>("/api/v2/healing/overview"), staleTime: 10_000, refetchInterval: 15_000 });
  const d = q.data;
  const waiting = d?.awaiting_approval.length ?? 0;
  const open = d?.breakers.filter((b) => b.state === "open").length ?? 0;
  return (
    <div className="grid">
      <Strip>
        <Stat label="repairs on record" value={String(d?.recoveries.length ?? 0)} />
        <Stat label="awaiting approval" value={String(waiting)} tone={waiting ? "warn" : ""} />
        <Stat label="capsules published" value={String(d?.capsules.length ?? 0)} />
        <Stat label="breakers open" value={String(open)} tone={open ? "bad" : ""} />
      </Strip>
      <Panel wide title="Awaiting approval" aside={<span className="muted">{waiting}</span>}>
        <QueryState q={q}>
          {d?.awaiting_approval.length ? (
            <ul className="list">{d.awaiting_approval.map((r) => <li key={r.recovery_id} className="proposal" data-sev="high">
              <div className="rec"><div className="what"><strong>{r.resource}</strong> <Tag tone="warn">{r.capsule_id ?? "no capsule"}</Tag></div><div className="when">{ago(r.started_at)}</div>
                <div className="sub">{r.reason}</div></div>
              <Stages r={r} />
              {me.data?.role === "operator" && <Decide r={r} />}</li>)}</ul>
          ) : <Empty>Nothing is waiting for a human decision.</Empty>}
          <p className="muted note">Approving only records your decision; the repair service then signs and sends the commands itself, with the same policy checks as any repair. Rejecting ends the repair. Operators only.</p>
        </QueryState>
      </Panel>
      <Panel title="Healing history">
        <QueryState q={q}>
          {d?.recoveries.length ? (
            <ul className="list">
              {d.recoveries.map((r) => (
                <li key={r.recovery_id}>
                  <div className="rec"><div className="what"><strong>{r.resource}</strong> <Tag tone={tone(r.state)}>{r.state.replace("_", " ")}</Tag> {r.simulated && <Tag>simulated</Tag>}</div>
                    <div className="when">{ago(r.started_at)}</div></div>
                  <Stages r={r} />
                  <div className="muted">{r.capsule_id ? `${r.capsule_id}@${r.capsule_version} · ` : ""}attempt {r.attempt} · {r.tenant_id}{r.time_to_recovery_s != null && ` · recovered in ${r.time_to_recovery_s.toFixed(1)}s`}{r.reason && ` · ${r.reason}`}</div>
                </li>
              ))}
            </ul>
          ) : <Empty>No repairs have run.</Empty>}
        </QueryState>
      </Panel>
      <Panel title="Capsules and circuit breakers">
        <QueryState q={q}>
          {d?.capsules.length ? (
            <div className="tablewrap"><table className="data"><thead><tr><th>Capsule</th><th>Version</th><th>Status</th><th>Breaker</th></tr></thead>
              <tbody>{d.capsules.map((c) => {
                const b = d.breakers.find((x) => x.capsule_id === c.capsule_id);
                return <tr key={`${c.capsule_id}@${c.version}`}><td><strong>{c.capsule_id}</strong></td><td>v{c.version}</td>
                  <td>{c.revoked ? <Tag tone="bad">revoked</Tag> : <Tag tone="ok">published</Tag>}</td>
                  <td><Tag tone={b?.state === "open" ? "bad" : "ok"}>{`breaker ${b?.state ?? "closed"}${b?.state === "open" ? ` (${b.failures} failures)` : ""}`}</Tag></td></tr>;
              })}</tbody></table></div>
          ) : <Empty>No capsules published.</Empty>}
        </QueryState>
      </Panel>
    </div>
  );
}
