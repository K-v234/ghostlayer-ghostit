import { useMemo } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { ago, num, commLabel } from "../../lib/format";
import { RANK, FRESH_S, bucketAlerts, severityMix, endpointsReporting } from "../../lib/overview";
import type { Alert, AlertPage, Incident, Inventory, Stats } from "../../lib/types";
import { useLive } from "../../stores/session";
import { Empty, Panel, QueryState, Sev, Stat, Tag } from "../../components/ui";

function ActivityChart({ alerts }: { alerts: Alert[] }) {
  const { counts, crit, from, to } = useMemo(() => bucketAlerts(alerts), [alerts]);
  if (!counts.length) return <Empty>No stored alerts yet.</Empty>;
  const max = Math.max(1, ...counts), w = 600, h = 120, bw = w / counts.length;
  return (
    <figure className="chart">
      <svg viewBox={`0 0 ${w} ${h + 18}`} role="img" aria-label={`Alert activity, ${alerts.length} stored alerts from ${ago(from)} to ${ago(to)}, busiest slot ${max}`} preserveAspectRatio="none">
        {[0.25, 0.5, 0.75].map((f) => <line key={f} x1="0" x2={w} y1={h - f * (h - 6)} y2={h - f * (h - 6)} className="grid-line" />)}
        {counts.map((v, i) => {
          const bh = (v / max) * (h - 6), ch = (crit[i] / max) * (h - 6);
          return <g key={i}><rect x={i * bw + 2} width={Math.max(1, bw - 4)} y={h - bh} height={bh} rx="1.5" className="bar" />
            {ch > 0 && <rect x={i * bw + 2} width={Math.max(1, bw - 4)} y={h - ch} height={ch} rx="1.5" className="bar-crit" />}</g>;
        })}
        <text x="0" y={h + 14} className="axis">{ago(from)}</text><text x={w} y={h + 14} textAnchor="end" className="axis">{ago(to)}</text>
      </svg>
      <figcaption className="muted">The {alerts.length} most recent stored alerts, grouped by time. Darker bars are score 90 and above.</figcaption>
    </figure>
  );
}

export function CommandCentre() {
  const stats = useQuery({ queryKey: ["stats"], queryFn: () => api<Stats>("/api/stats"), staleTime: 10_000, refetchInterval: 15_000 });
  const incidents = useQuery({ queryKey: ["incidents"], queryFn: () => api<{ total: number; incidents: Incident[] }>("/api/incidents?limit=50"), staleTime: 15_000 });
  const inventory = useQuery({ queryKey: ["inventory"], queryFn: () => api<Inventory>("/api/v2/endpoints"), staleTime: 15_000, refetchInterval: 30_000 });
  const recent = useQuery({ queryKey: ["alerts", "overview"], queryFn: () => api<AlertPage>("/api/v2/alerts?limit=100&cursor=0"), staleTime: 10_000, refetchInterval: 30_000 });
  const events = useLive((s) => s.events);
  const p = stats.data?.pipeline;
  const restricted = !!stats.data?.pipeline_restricted;
  const open = useMemo(() => (incidents.data?.incidents ?? []).filter((i) => !i.closed)
    .sort((a, b) => (RANK[a.severity] ?? 3) - (RANK[b.severity] ?? 3) || Date.parse(b.updated_at) - Date.parse(a.updated_at)), [incidents.data]);
  const mix = severityMix(incidents.data?.incidents ?? []);
  const mixTotal = mix.critical + mix.high + mix.alert;
  const eps = inventory.data?.endpoints ?? [];
  return (
    <div className="overview">
      <section className="kpis" aria-label="Key figures">
        <QueryState q={stats}>
          <div className="kpi-row">
            <Stat label="open incidents" value={num(stats.data?.open_incidents)} tone={stats.data?.open_incidents ? "warn" : ""} />
            <Stat label="critical" value={num(stats.data?.critical_incidents)} tone={stats.data?.critical_incidents ? "bad" : ""} />
            <Stat label={`of ${num(inventory.data?.total)} endpoints reporting`} value={inventory.data ? num(endpointsReporting(eps)) : "–"} tone={inventory.data && endpointsReporting(eps) < (inventory.data.total ?? 0) ? "warn" : ""} />
            <Stat label="events stored" value={restricted ? "operators only" : num(p?.total)} />
            <Stat label="processes seen" value={restricted ? "operators only" : num(p?.unique_procs)} />
            <Stat label="last event" value={restricted ? "operators only" : p?.last_seen ? ago(p.last_seen) : "–"} />
          </div>
        </QueryState>
      </section>
      <div className="overview-grid">
        <div className="col-main">
          <Panel title="Alert activity">
            <QueryState q={recent}><ActivityChart alerts={recent.data?.items ?? []} /></QueryState>
          </Panel>
          <Panel title="Incident queue" aside={<Link to="/investigation" className="link">Open Investigation Studio</Link>}>
            <QueryState q={incidents}>
              {open.length === 0 ? <Empty>No open incidents. Closed ones stay in Investigation Studio.</Empty> : (
                <>
                  {mixTotal > 0 && (
                    <div className="mix" role="img" aria-label={`Open incidents by severity: ${mix.critical} critical, ${mix.high} high, ${mix.alert} other`}>
                      {(["critical", "high", "alert"] as const).map((k) => mix[k] > 0 && <span key={k} className={`mix-${k}`} style={{ flexGrow: mix[k] }}>{mix[k]} {k === "alert" ? "other" : k}</span>)}
                    </div>
                  )}
                  <ul className="queue">
                    {open.slice(0, 6).map((i) => (
                      <li key={i.incident_id} data-sev={i.severity}>
                        <div className="q-main"><Sev s={i.severity} /> <strong>{i.tactic_name ?? "Unclassified"}</strong>{i.technique_id && <Tag>{i.technique_id} {i.technique_name}</Tag>}</div>
                        <div className="q-sum clip">{i.summary}</div>
                        <div className="q-meta muted"><span className="mono">{i.host}</span><span>{i.alert_count} alerts</span><span>{(i.confidence * 100).toFixed(0)}% confidence</span><span>updated {ago(i.updated_at)}</span></div>
                      </li>
                    ))}
                  </ul>
                  {open.length > 6 && <p className="muted note">{open.length - 6} more open incidents in Investigation Studio.</p>}
                </>
              )}
            </QueryState>
          </Panel>
        </div>
        <div className="col-side">
          <Panel title="Live alerts" aside={<span className="muted">{events.length} this session</span>}>
            {events.length === 0 ? <Empty>No alerts since you opened this workspace. New ones appear here as they arrive.</Empty> : (
              <ul className="feed">
                {events.slice(0, 10).map((e) => (
                  <li key={`${e.seq}-${e.ref.comm}`}><Sev s={e.severity} /> <strong>{commLabel(e.ref.comm) || "unknown"}</strong> <span className="muted">{e.title}</span>
                    {e.count > 1 && <span className="muted"> ×{e.count}</span>} <span className="muted right">{ago(e.ts)}</span></li>
                ))}
              </ul>
            )}
          </Panel>
          <Panel title="Endpoints" aside={<Link to="/endpoints" className="link">Details</Link>}>
            <QueryState q={inventory}>
              {eps.length === 0 ? <Empty>No endpoints enrolled.</Empty> : (
                <ul className="eps">
                  {eps.slice(0, 8).map((x) => {
                    const fresh = x.status === "active" && Date.now() - Date.parse(x.last_seen) < FRESH_S * 1000;
                    return <li key={`${x.tenant_id}/${x.endpoint_id}`}><span className={`dot ${fresh ? "dot-live" : "dot-reconnecting"}`} aria-hidden />
                      <span className="ep-name">{x.hostname || x.endpoint_id}</span><span className="muted">{x.platform}</span><span className="muted right">{fresh ? ago(x.last_seen) : `quiet · ${ago(x.last_seen)}`}</span></li>;
                  })}
                </ul>
              )}
            </QueryState>
          </Panel>
        </div>
      </div>
    </div>
  );
}
