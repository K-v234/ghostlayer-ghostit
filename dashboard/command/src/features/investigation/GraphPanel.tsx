import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, ApiError } from "../../lib/api";
import { ago, commLabel } from "../../lib/format";
import type { GEdge, GNode, Graph, SourceEvent, Timeline, TimelineEvent } from "../../lib/types";
import { Empty, Panel, QueryState, Tag } from "../../components/ui";
import { VirtualTable, type Column } from "../../components/VirtualTable";
import { GraphCanvas } from "./GraphCanvas";
import type { Hit } from "./layout";

function SourceEventView({ id }: { id: number }) {
  const q = useQuery({ queryKey: ["event", id], queryFn: () => api<SourceEvent>(`/api/v2/events/${id}`), staleTime: Infinity });
  return (
    <QueryState q={q}>
      {q.data && <dl className="kv">{(["id", "type", "kind", "comm", "pid", "ppid", "score", "file", "daddr", "dport", "reasons", "host", "machine_id"] as const).filter((k) => q.data![k] !== "" && q.data![k] !== 0)
        .map((k) => <div key={k}><dt>{k}</dt><dd>{String(q.data![k])}</dd></div>)}<div><dt>received</dt><dd>{ago(q.data.received_at)}</dd></div></dl>}
    </QueryState>
  );
}

const tlCols = (focus: number): Column<TimelineEvent>[] => [
  { key: "t", header: "When", width: "80px", cell: (e) => ago(e.received_at) },
  { key: "type", header: "Type", width: "110px", cell: (e) => <Tag tone={e.alert ? (e.score >= 90 ? "bad" : "warn") : undefined}>{e.type}</Tag> },
  { key: "who", header: "Process", width: "minmax(120px, 1fr)", cell: (e) => `${commLabel(e.comm)} (${e.pid})` },
  { key: "what", header: "Detail", width: "minmax(200px, 3fr)", cell: (e) => (e.id === focus ? "▶ " : "") + (e.reason || e.file || e.peer || "") },
];

function TimelineView({ alertId, window, onPick }: { alertId: number; window: number; onPick: (id: number) => void }) {
  const q = useQuery({ queryKey: ["timeline", alertId, window], queryFn: () => api<Timeline>(`/api/v2/investigation/timeline?alert_id=${alertId}&window=${window}`), staleTime: 30_000,
    retry: (n, err) => err instanceof ApiError && err.status === 404 && n < 5, retryDelay: 3000 });
  return (
    <QueryState q={q}>
      {q.data && (q.data.events.length ? <>
        <VirtualTable label="Forensic timeline" rows={q.data.events} columns={tlCols(q.data.focus_id)} rowKey={(e) => e.id} height={260} onRowClick={(e) => onPick(e.id)} />
        <p className="muted note">{q.data.events.length} events{q.data.truncated ? " (first 400 shown)" : ""}: the focus process, its parent, its children and every alert on this machine within ±{q.data.window_s}s. Click a row for the source event.</p>
      </> : <Empty>No events in this window.</Empty>)}
    </QueryState>
  );
}

export function GraphPanel({ alertId, onClose }: { alertId: number; onClose: () => void }) {
  const [window, setWindow] = useState(120);
  const [sel, setSel] = useState<Hit>(null);
  const [src, setSrc] = useState<number | null>(null);
  const q = useQuery({ queryKey: ["graph", alertId, window], queryFn: () => api<Graph>(`/api/v2/investigation/graph?alert_id=${alertId}&window=${window}`), staleTime: 30_000,
    // a fresh alert can reach the evidence store a few seconds after the alert list: retry 404 briefly
    retry: (n, err) => err instanceof ApiError && err.status === 404 && n < 5, retryDelay: 3000 });
  const g = q.data;
  const node: GNode | undefined = sel?.type === "node" ? g?.nodes.find((n) => n.id === sel.id) : undefined;
  const edge: GEdge | undefined = sel?.type === "edge" ? g?.edges.find((e) => e.id === sel.id) : undefined;
  return (
    <Panel wide title="Evidence graph" aside={<span><label className="muted">Window{" "}
      <select value={window} onChange={(e) => { setWindow(Number(e.target.value)); setSel(null); setSrc(null); }} aria-label="Time window">{[30, 60, 120, 300, 600].map((w) => <option key={w} value={w}>±{w}s</option>)}</select></label>{" "}
      <button className="link" onClick={onClose}>Close</button></span>}>
      <QueryState q={q}>
        {g && (
          <div className="graph-layout">
            <div>
              <GraphCanvas graph={g} selected={sel} onSelect={(h) => { setSel(h); setSrc(null); }} />
              <p className="muted note">{g.nodes.length} nodes · {g.edges.length} links{g.truncated_nodes ? ` · ${g.truncated_nodes} quieter nodes hidden` : ""} · focus: <strong>{commLabel(g.focus.comm)}</strong> pid {g.focus.pid} ({g.focus.type}, score {g.focus.score}).
                Circles are processes, squares are peers and files; solid lines are process spawns, orange lines are connections, dashed lines are files. All links are observed, none inferred. Scroll to zoom, drag to pan, click to inspect.</p>
            </div>
            <aside className="inspector" aria-label="Inspector">
              {!node && !edge && <Empty>Select a node or a link.</Empty>}
              {node && (<div><h3>{node.label}</h3>
                <p className="muted">{node.kind}{node.pid ? ` · pid ${node.pid}` : ""} · {node.events} events{node.more ? ` · +${node.more} more peers/files not shown` : ""}{node.observed_events === false ? " · not seen inside the window" : ""}</p>
                {node.last && <p className="muted">active {ago(node.first)} → {ago(node.last)}</p>}
                {node.evidence?.length ? <ul className="list">{node.evidence.map((e) => <li key={e.id}><Tag tone={e.score >= 90 ? "bad" : "warn"}>{e.type} {e.score}</Tag> <span className="muted">{e.reason}</span>{" "}
                  <button className="link" onClick={() => setSrc(e.id)}>source event</button></li>)}</ul> : <p className="muted">No detector evidence on this node.</p>}</div>)}
              {edge && (<div><h3>{edge.kind === "spawn" ? "Process spawn" : edge.kind === "connect" ? "Network connection" : "File access"}</h3>
                <p className="muted">{edge.observed ? "Observed" : "Inferred"} · {edge.count} event{edge.count === 1 ? "" : "s"}</p>
                <button className="link" onClick={() => setSrc(edge.evidence_event_id)}>Jump to source event</button></div>)}
              {src != null && <div><h3>Source event</h3><SourceEventView id={src} /></div>}
            </aside>
          </div>
        )}
      </QueryState>
      <h3>Forensic timeline</h3>
      <TimelineView alertId={alertId} window={window} onPick={setSrc} />
    </Panel>
  );
}
