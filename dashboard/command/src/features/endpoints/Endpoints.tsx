import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { ago, num, commLabel } from "../../lib/format";
import { FRESH_MINUTES, endpointsReporting } from "../../lib/overview";
import type { Endpoint, EndpointProfile, Inventory, InventoryEndpoint, Me } from "../../lib/types";
import { Empty, Panel, QueryState, Stat, Strip, Tag } from "../../components/ui";
import { VirtualTable, type Column } from "../../components/VirtualTable";

const cols: Column<Endpoint>[] = [
  { key: "comm", header: "Process", width: "minmax(160px, 2fr)", cell: (e) => e.comm },
  { key: "pid", header: "PID", width: "80px", cell: (e) => e.pid },
  { key: "ev", header: "Events", width: "110px", cell: (e) => num(e.event_count) },
  { key: "al", header: "Alerts", width: "80px", cell: (e) => e.alerts },
  { key: "sc", header: "Max score", width: "90px", cell: (e) => e.max_score },
  { key: "seen", header: "Last seen", width: "100px", cell: (e) => ago(e.last_seen) },
];

function Activity({ values, bucket }: { values: number[]; bucket: number }) {
  const max = Math.max(1, ...values), w = 360, h = 56, bw = w / values.length;
  return (
    <svg viewBox={`0 0 ${w} ${h}`} role="img" aria-label={`Events per ${bucket / 60} minutes, peak ${num(max)}`} className="spark">
      {values.map((v, i) => <rect key={i} x={i * bw + 1} width={Math.max(1, bw - 2)} y={h - (v / max) * (h - 4)} height={(v / max) * (h - 4)} rx={1} className="bar" />)}
    </svg>
  );
}

export function ProfileView({ ep }: { ep: InventoryEndpoint }) {
  const q = useQuery({ queryKey: ["profile", ep.tenant_id, ep.endpoint_id], staleTime: 30_000,
    queryFn: () => api<EndpointProfile>(`/api/v2/endpoints/${encodeURIComponent(ep.endpoint_id)}/profile?tenant=${encodeURIComponent(ep.tenant_id)}`) });
  const p = q.data?.profile;
  return (
    <QueryState q={q}>
      {p && (!p.has_telemetry ? <Empty>No telemetry has been stored for this endpoint yet.</Empty> : (
        <div className="profile">
          <p className="muted">Last {Math.round(p.span_s / 60)} minutes up to the newest stored event ({ago(p.last_event_at)}). Counts of stored events only; nothing here is modelled.</p>
          <Activity values={p.activity ?? []} bucket={p.bucket_s ?? 300} />
          <div className="cols">
            <div><h4>Busiest processes</h4><ul className="list">{p.processes?.map((x) => <li key={x.comm}>{commLabel(x.comm)} <span className="muted">{num(x.events)} events · {x.pids} pid{x.pids === 1 ? "" : "s"}</span></li>)}</ul></div>
            <div><h4>Network peers</h4>{p.peers?.length ? <ul className="list">{p.peers.map((x) => <li key={`${x.addr}:${x.port}`}>{x.addr}:{x.port} <span className="muted">{num(x.events)}</span></li>)}</ul> : <p className="muted">No outbound connections seen.</p>}</div>
            <div><h4>Event types</h4><ul className="list">{p.types?.map((x) => <li key={x.type}>{x.type} <span className="muted">{num(x.events)}</span></li>)}</ul></div>
          </div>
          <h4>Alerts in this window</h4>
          <p>{p.alerts?.tagged ? <Tag tone="warn">{p.alerts.tagged} on this endpoint, top score {p.alerts.tagged_top_score}</Tag> : <Tag tone="ok">none tagged to this endpoint</Tag>}{" "}
            {p.alerts?.untagged ? <Tag tone="warn">{p.alerts.untagged} not tagged to any machine, top score {p.alerts.untagged_top_score}</Tag> : null}</p>
          <h4>New compared with the previous {Math.round((p.drift_compared_s ?? 0) / 3600)} hours</h4>
          {!p.drift_known ? <p className="muted">No earlier telemetry to compare against, so nothing can be called new.</p>
            : p.new_processes?.length ? <ul className="list">{p.new_processes.map((x) => <li key={x.comm}><Tag tone="warn">new</Tag> {commLabel(x.comm)} <span className="muted">{num(x.events)} events</span></li>)}</ul> : <p className="muted">Every busy process was already active before this window.</p>}
        </div>
      ))}
    </QueryState>
  );
}

export function Endpoints() {
  const [open, setOpen] = useState<string | null>(null);
  const me = useQuery({ queryKey: ["me"], queryFn: () => api<Me>("/api/v2/me"), staleTime: 5 * 60_000 });
  const inv = useQuery({ queryKey: ["inventory"], queryFn: () => api<Inventory>("/api/v2/endpoints"), staleTime: 15_000, refetchInterval: 30_000 });
  const operator = me.data?.role === "operator";
  const q = useQuery({ queryKey: ["endpoints"], queryFn: () => api<{ total: number; endpoints: Endpoint[] }>("/api/endpoints"), staleTime: 15_000, enabled: operator });
  const [filter, setFilter] = useState("");
  const rows = useMemo(() => (q.data?.endpoints ?? []).filter((e) => e.comm.toLowerCase().includes(filter.toLowerCase())), [q.data, filter]);
  return (
    <div className="grid">
    {inv.data && <Strip>
      <Stat label="enrolled" value={String(inv.data.total)} />
      <Stat label={`reporting (seen in the last ${FRESH_MINUTES} min)`} value={String(endpointsReporting(inv.data.endpoints))} />
      <Stat label="linux" value={String(inv.data.endpoints.filter((e) => e.platform === "linux").length)} />
      <Stat label="windows" value={String(inv.data.endpoints.filter((e) => e.platform === "windows").length)} />
    </Strip>}
    <Panel wide title="Enrolled endpoints" aside={<span className="muted">{inv.data?.total ?? 0}</span>}>
      <QueryState q={inv}>
        {inv.data?.endpoints.length ? (
          <ul className="list">{inv.data.endpoints.map((x) => (
            <li key={`${x.tenant_id}/${x.endpoint_id}`}><div className="rec"><div className="what"><strong>{x.hostname || x.endpoint_id}</strong> <Tag tone={x.status === "active" ? "ok" : "bad"}>{x.status}</Tag> <Tag>{x.platform}</Tag></div><div className="when">last check-in {ago(x.last_seen)}</div>
              <div className="sub">agent {x.agent_version || "unknown"} · {x.tenant_id}/{x.endpoint_id}</div></div>
              <button className="link" aria-expanded={open === `${x.tenant_id}/${x.endpoint_id}`} onClick={() => setOpen(open === `${x.tenant_id}/${x.endpoint_id}` ? null : `${x.tenant_id}/${x.endpoint_id}`)}>
                {open === `${x.tenant_id}/${x.endpoint_id}` ? "Hide profile" : "Show profile"}</button>
              {open === `${x.tenant_id}/${x.endpoint_id}` && <ProfileView ep={x} />}</li>
          ))}</ul>
        ) : <Empty>No endpoints enrolled.</Empty>}
      </QueryState>
    </Panel>
    {operator && <Panel wide title="Most active processes" aside={<input className="search" placeholder="Filter by process" aria-label="Filter by process" value={filter} onChange={(e) => setFilter(e.target.value)} />}>
      <QueryState q={q}><VirtualTable label="Processes" rows={rows} columns={cols} rowKey={(e) => `${e.comm}-${e.pid}`} /></QueryState>
      <p className="muted note">Peer-cohort comparison needs more than one endpoint per tenant and is not shown.</p>
    </Panel>}
    </div>
  );
}
