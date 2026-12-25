import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { ago } from "../../lib/format";
import type { IsolationProposal } from "../../lib/types";
import { Empty, Panel, QueryState, Sev, Tag } from "../../components/ui";

const expiry = (t: string): string => {
  const s = Math.round((Date.parse(t) - Date.now()) / 1000);
  if (Number.isNaN(s)) return "";
  if (s <= 0) return "· expired";
  return `· expires in ${s < 60 ? `${s}s` : s < 3600 ? `${Math.floor(s / 60)}m` : `${Math.floor(s / 3600)}h`}`;
};

const post = (path: string, body: object) => api<unknown>(path, { method: "POST", body: JSON.stringify(body) });

function Pending({ p }: { p: IsolationProposal }) {
  const qc = useQueryClient();
  const [note, setNote] = useState("");
  const decide = useMutation({
    mutationFn: (action: "approve" | "deny") => post(`/api/isolation/proposals/${p.proposal_id}/${action}`, { note }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["isolation"] }),
  });
  return (
    <li className="proposal" data-sev={p.severity || "high"}>
      <div><Sev s={p.severity || "high"} /> <strong>{p.endpoint_id}</strong> <Tag>{p.source}</Tag> <span className="muted">requested by {p.requested_by} · {ago(p.created_at)} {expiry(p.expires_at)}</span></div>
      <div className="clip">{p.case?.why ?? p.reason}</div>
      {p.case?.history?.note && <div className="muted">History: {p.case.history.note}</div>}
      <p className="muted">Approving lets GCRF cut {p.endpoint_id} off the network. A named person other than the requester must decide.</p>
      <div className="actions">
        <input className="search" aria-label={`Note for ${p.endpoint_id}`} placeholder="Note (optional)" maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} />
        <button disabled={decide.isPending} onClick={() => decide.mutate("approve")}>Approve isolation</button>{" "}
        <button disabled={decide.isPending} onClick={() => decide.mutate("deny")}>Deny</button>
      </div>
      {decide.error && <p className="empty error" role="alert">{(decide.error as Error).message}</p>}
    </li>
  );
}

const VERDICTS: [string, string][] = [["true_positive", "Real attack"], ["false_positive", "False alarm"], ["unknown", "Unknown"]];

function Decided({ p }: { p: IsolationProposal }) {
  const qc = useQueryClient();
  const c = p.case;
  const verdict = useMutation({
    mutationFn: (v: string) => post(`/api/isolation/outcomes/${c!.outcome_id}/verdict`, { verdict: v }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["isolation"] }),
  });
  const open = !!c && c.outcome !== "pending" && !c.verdict;
  return (
    <li>
      <div><Tag tone={p.status === "denied" ? "warn" : p.status === "executed" || p.status === "simulated" ? "ok" : "neutral"}>{p.status}</Tag> <strong>{p.endpoint_id}</strong>
        {c?.verdict && <> <Tag tone={c.verdict === "true_positive" ? "bad" : "ok"}>{c.verdict.replace("_", " ")}</Tag></>}
        <span className="muted"> {p.decided_by ? `decided by ${p.decided_by} · ` : ""}{ago(p.created_at)}</span></div>
      <div className="clip">{c?.why ?? p.reason}</div>
      {open && (
        <div className="actions"><span className="muted">Was this a real attack?</span>{" "}
          {VERDICTS.map(([v, label]) => <button key={v} disabled={verdict.isPending} onClick={() => verdict.mutate(v)}>{label}</button>)}</div>
      )}
      {verdict.error && <p className="empty error" role="alert">{(verdict.error as Error).message}</p>}
    </li>
  );
}

export function ResponseDesk() {
  const q = useQuery({ queryKey: ["isolation"], queryFn: () => api<{ total: number; proposals: IsolationProposal[] }>("/api/isolation/proposals?limit=100"), staleTime: 5_000, refetchInterval: 15_000 });
  const all = q.data?.proposals ?? [];
  const pending = all.filter((p) => p.status === "pending");
  const rest = all.filter((p) => p.status !== "pending");
  return (
    <div className="grid">
      <Panel wide title="Waiting for a decision" aside={<span className="muted">{pending.length}</span>}>
        <QueryState q={q}>
          {pending.length ? <ul className="list" aria-label="Pending proposals">{pending.map((p) => <Pending key={p.proposal_id} p={p} />)}</ul> : <Empty>Nothing is waiting. No machine is isolated without a named person's approval.</Empty>}
        </QueryState>
      </Panel>
      <Panel wide title="Decided and finished">
        <QueryState q={q}>
          {rest.length ? <ul className="list" aria-label="Decided proposals">{rest.map((p) => <Decided key={p.proposal_id} p={p} />)}</ul> : <Empty>No earlier cases.</Empty>}
        </QueryState>
      </Panel>
    </div>
  );
}
