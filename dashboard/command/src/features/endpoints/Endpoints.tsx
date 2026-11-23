import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { ago, num } from "../../lib/format";
import type { Endpoint } from "../../lib/types";
import { Panel, QueryState } from "../../components/ui";
import { VirtualTable, type Column } from "../../components/VirtualTable";

const cols: Column<Endpoint>[] = [
  { key: "comm", header: "Process", width: "minmax(160px, 2fr)", cell: (e) => e.comm },
  { key: "pid", header: "PID", width: "80px", cell: (e) => e.pid },
  { key: "ev", header: "Events", width: "110px", cell: (e) => num(e.event_count) },
  { key: "al", header: "Alerts", width: "80px", cell: (e) => e.alerts },
  { key: "sc", header: "Max score", width: "90px", cell: (e) => e.max_score },
  { key: "seen", header: "Last seen", width: "100px", cell: (e) => ago(e.last_seen) },
];

export function Endpoints() {
  const q = useQuery({ queryKey: ["endpoints"], queryFn: () => api<{ total: number; endpoints: Endpoint[] }>("/api/endpoints"), staleTime: 15_000 });
  const [filter, setFilter] = useState("");
  const rows = useMemo(() => (q.data?.endpoints ?? []).filter((e) => e.comm.toLowerCase().includes(filter.toLowerCase())), [q.data, filter]);
  return (
    <Panel title="Most active processes" aside={<input className="search" placeholder="Filter by process" aria-label="Filter by process" value={filter} onChange={(e) => setFilter(e.target.value)} />}>
      <QueryState q={q}><VirtualTable label="Processes" rows={rows} columns={cols} rowKey={(e) => `${e.comm}-${e.pid}`} /></QueryState>
      <p className="muted note">Per-endpoint immune profiles (baseline, drift, peer cohort) need the endpoint inventory API and are not connected yet.</p>
    </Panel>
  );
}
