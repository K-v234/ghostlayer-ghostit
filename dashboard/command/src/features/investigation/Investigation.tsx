import { useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { ago, commLabel } from "../../lib/format";
import type { AlertPage, Chain, Incident, IncidentAlerts, Me } from "../../lib/types";
import { GraphPanel } from "./GraphPanel";
import { IncidentStory } from "./IncidentStory";
import { Empty, Panel, QueryState, Sev, Tag } from "../../components/ui";
import { VirtualTable, type Column } from "../../components/VirtualTable";
import type { Alert } from "../../lib/types";
import { sevFromScore } from "../../lib/format";

const alertCols: Column<Alert>[] = [
  { key: "sev", header: "Severity", width: "90px", cell: (a) => <Sev s={sevFromScore(a.score)} /> },
  { key: "score", header: "Score", width: "60px", cell: (a) => a.score },
  { key: "comm", header: "Source", width: "minmax(140px, 1fr)", cell: (a) => commLabel(a.comm) },
  { key: "why", header: "Evidence", width: "minmax(220px, 3fr)", cell: (a) => (a.reasons?.[1] ?? a.reasons?.[0] ?? a.type) },
  { key: "when", header: "When", width: "90px", cell: (a) => ago(a.received_at) },
];

export function Investigation() {
  const [params, setParams] = useSearchParams();
  const alertId = Number(params.get("alert")) || 0;
  const [storyId, setStoryId] = useState<string | null>(null);
  const panelTop = useRef<HTMLDivElement>(null);
  // The graph and story panels open above the incident list; bring them into view so a click never looks like "nothing happened".
  useEffect(() => { if (storyId || alertId > 0) panelTop.current?.scrollIntoView?.({ behavior: "smooth", block: "start" }); }, [storyId, alertId]);
  const open = (id: number | string) => setParams({ alert: String(id) });
  const [note, setNote] = useState("");
  // The alert's own id is a UUID; the evidence graph is keyed by the numeric id of the source event, which the API returns as event_id.
  const investigate = async (incidentId: string) => {
    setNote("");
    try {
      const r = await api<IncidentAlerts>(`/api/v2/incidents/${encodeURIComponent(incidentId)}/alerts`);
      const a = r.alerts.find((x) => x.event_id);
      if (a?.event_id) open(a.event_id); else setNote("No source event is linked to this incident's alerts, so there is no evidence graph to show.");
    } catch { setNote("Could not load this incident's alerts. Try again."); }
  };
  const incidents = useQuery({ queryKey: ["incidents"], queryFn: () => api<{ total: number; incidents: Incident[] }>("/api/incidents?limit=50"), staleTime: 15_000 });
  const me = useQuery({ queryKey: ["me"], queryFn: () => api<Me>("/api/v2/me"), staleTime: 5 * 60_000 });
  const isOperator = me.data?.role === "operator";   // the attack-chain feed is operator-only (chains carry no tenant)
  const chains = useQuery({ queryKey: ["chains"], queryFn: () => api<{ chains: Chain[] }>("/api/pipeline/chains"), staleTime: 15_000, enabled: isOperator });
  const alerts = useInfiniteQuery({
    queryKey: ["alerts"], initialPageParam: 0, staleTime: 5_000,
    queryFn: ({ pageParam }) => api<AlertPage>(`/api/v2/alerts?limit=100&cursor=${pageParam}`),
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });
  const rows = alerts.data?.pages.flatMap((p) => p.items) ?? [];
  return (
    <div className="grid">
      <div ref={panelTop} />
      {note && <p className="muted" role="status">{note}</p>}
      {alertId > 0 && <GraphPanel alertId={alertId} onClose={() => setParams({})} />}
      {storyId && <IncidentStory incidentId={storyId} onClose={() => setStoryId(null)} />}
      <Panel title="Incidents" wide={!isOperator} aside={<span className="muted">{incidents.data?.total ?? 0}</span>}>
        <QueryState q={incidents}>
          {incidents.data?.incidents.length ? (
            <ul className="list">
              {incidents.data.incidents.map((i) => (
                <li key={i.incident_id} data-sev={i.severity}>
                  <div><Sev s={i.severity} /> <strong>{i.tactic_name ?? "Unclassified"}</strong> {i.technique_id && <Tag>{i.technique_id} {i.technique_name}</Tag>} {i.closed && <Tag tone="ok">closed</Tag>}</div>
                  <div className="muted">{i.alert_count} alerts · confidence {(i.confidence * 100).toFixed(0)}% · {i.host} · updated {ago(i.updated_at)}</div>
                  <div className="clip">{i.summary}</div>
                  <button className="link" onClick={() => investigate(i.incident_id)}>Investigate</button> <button className="link" onClick={() => setStoryId(i.incident_id)}>Explain</button>
                </li>
              ))}
            </ul>
          ) : <Empty>No incidents.</Empty>}
        </QueryState>
      </Panel>
      {isOperator && (
      <Panel title="Attack chains">
        <QueryState q={chains}>
          {chains.data?.chains.length ? (
            <ul className="list">
              {chains.data.chains.map((c) => (
                <li key={c.chain_id}><Sev s={c.severity} /> <strong>{c.stages.join(" → ") || c.current_stage}</strong> {c.escalating && <Tag tone="bad">escalating</Tag>}
                  <div className="muted">{c.event_count} events over {c.duration_s}s · {c.techniques.join(", ")}</div></li>
              ))}
            </ul>
          ) : <Empty>No active chains.</Empty>}
        </QueryState>
      </Panel>
      )}
      <Panel wide title="Alert stream (newest first)" aside={alerts.hasNextPage ? <button className="link" onClick={() => alerts.fetchNextPage()}>Load older</button> : <span className="muted">end of recent alerts</span>}>
        <QueryState q={alerts}>
          <VirtualTable label="Alerts" rows={rows} columns={alertCols} rowKey={(a) => a.id} onRowClick={(a) => open(a.id)} onNearEnd={() => { if (alerts.hasNextPage && !alerts.isFetchingNextPage) alerts.fetchNextPage(); }} />
        </QueryState>
      </Panel>
    </div>
  );
}
