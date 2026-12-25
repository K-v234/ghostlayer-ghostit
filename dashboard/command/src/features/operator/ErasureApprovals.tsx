import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { ago } from "../../lib/format";
import { Empty, Panel, QueryState, Tag } from "../../components/ui";

interface PendingRow { approval_id: string; customer_id: string; requested_by: string; requested_at: string; expires_at: string }
interface Pending { total: number; pending: PendingRow[] }
interface Approved { erasure_id: string; customer_id: string; status: string }
interface EStatus { erasure_id: string; customer_id: string; status: string; rows_deleted?: number | null }

const DONE = new Set(["complete", "failed"]);
const post = <T,>(path: string) => api<T>(path, { method: "POST" });
const when = (iso: string) => iso.slice(0, 16).replace("T", " ");

function Run({ id, customer }: { id: string; customer: string }) {
  const q = useQuery({
    queryKey: ["op-erasure-status", id],
    queryFn: () => api<EStatus>(`/api/compliance/erasure/status/${id}`),
    refetchInterval: (query) => (DONE.has(query.state.data?.status ?? "") ? false : 3000),
  });
  const s = q.data?.status ?? "running";
  const tone = s === "complete" ? "ok" : s === "failed" ? "bad" : "warn";
  return (
    <li>
      <Tag tone={tone}>{s}</Tag> <strong>{customer}</strong>{" "}
      {typeof q.data?.rows_deleted === "number" && <span className="muted">{q.data.rows_deleted.toLocaleString("en-US")} rows deleted</span>}
      {q.error ? <span className="muted"> status unavailable: {(q.error as Error).message}</span> : null}
    </li>
  );
}

export function ErasureApprovals({ customers }: { customers: string[] }) {
  const qc = useQueryClient();
  const pending = useQuery({
    queryKey: ["op-erasure-pending"],
    queryFn: () => api<Pending>("/api/compliance/erasure/pending"),
    staleTime: 10_000, refetchInterval: 15_000,
  });
  const [confirming, setConfirming] = useState<string | null>(null);
  const [runs, setRuns] = useState<{ id: string; customer: string }[]>([]);
  const [note, setNote] = useState("");
  const [target, setTarget] = useState("");
  const [typed, setTyped] = useState("");
  const refresh = () => qc.invalidateQueries({ queryKey: ["op-erasure-pending"] });

  const act = useMutation({
    mutationFn: (v: { kind: "approve" | "reject" | "cancel"; id: string }) =>
      post<Approved | { status: string }>(`/api/compliance/erasure/approvals/${v.id}/${v.kind}`),
    onSuccess: (r, v) => {
      setConfirming(null);
      if (v.kind === "approve") {
        const a = r as Approved;
        setRuns((x) => [{ id: a.erasure_id, customer: a.customer_id }, ...x]);
        setNote("Approved: the erasure is running.");
      } else setNote(v.kind === "reject" ? "Request rejected." : "Request withdrawn.");
      refresh();
    },
  });
  const request = useMutation({
    mutationFn: (cid: string) => post<{ approval_id: string }>(`/api/compliance/erasure/${encodeURIComponent(cid)}`),
    onSuccess: () => { setTyped(""); setNote("Request opened. A different operator must approve it."); refresh(); },
  });
  const chosen = target || customers[0] || "";
  const canRequest = chosen !== "" && typed === chosen && !request.isPending;

  return (
    <Panel wide title="Permanent erasure" aside={<span className="muted">two different operators required</span>}>
      <p className="muted note">An erasure deletes a customer's data from PostgreSQL, ClickHouse and the Parquet archive and cannot be undone. The operator who requests it cannot approve it: a different platform operator must.</p>
      <QueryState q={pending}>
        {pending.data?.pending.length ? (
          <ul className="list">{pending.data.pending.map((r) => (
            <li key={r.approval_id} className="proposal" data-sev="critical">
              <div className="rec"><div className="what"><Tag tone="warn">awaiting second approver</Tag> <strong>{r.customer_id}</strong></div><div className="when">expires {when(r.expires_at)}</div>
                <div className="sub">requested by {r.requested_by} · {ago(r.requested_at)}</div></div>
              {confirming === r.approval_id ? (
                <>
                  <span>Permanently erase all data of {r.customer_id}?</span>{" "}
                  <button type="button" disabled={act.isPending} onClick={() => act.mutate({ kind: "approve", id: r.approval_id })}>Confirm erasure</button>{" "}
                  <button type="button" onClick={() => setConfirming(null)}>Keep</button>
                </>
              ) : (
                <>
                  <button type="button" onClick={() => setConfirming(r.approval_id)}>Approve</button>{" "}
                  <button type="button" disabled={act.isPending} onClick={() => act.mutate({ kind: "reject", id: r.approval_id })}>Reject</button>{" "}
                  <button type="button" disabled={act.isPending} onClick={() => act.mutate({ kind: "cancel", id: r.approval_id })}>Withdraw</button>
                </>
              )}
            </li>
          ))}</ul>
        ) : <Empty>No pending erasure requests.</Empty>}
      </QueryState>
      {act.error ? <p className="empty error" role="alert">{(act.error as Error).message}</p> : null}
      {runs.length > 0 && (<><h3>Running</h3><ul className="list">{runs.map((x) => <Run key={x.id} id={x.id} customer={x.customer} />)}</ul></>)}
      <h3>Request an erasure</h3>
      <form onSubmit={(e) => { e.preventDefault(); if (canRequest) request.mutate(chosen); }}>
        <label>Customer <select value={chosen} onChange={(e) => { setTarget(e.target.value); setTyped(""); }}>{customers.map((c) => <option key={c} value={c}>{c}</option>)}</select></label>{" "}
        <label>Type the customer id to confirm <input value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" /></label>{" "}
        <button type="submit" disabled={!canRequest}>Request erasure</button>
      </form>
      {request.error ? <p className="empty error" role="alert">{(request.error as Error).message}</p> : null}
      {note && <p className="muted note" role="status">{note}</p>}
    </Panel>
  );
}
