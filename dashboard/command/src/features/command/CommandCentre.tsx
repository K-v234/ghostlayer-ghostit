import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { ago, num, commLabel } from "../../lib/format";
import type { Stats } from "../../lib/types";
import { useLive } from "../../stores/session";
import { Empty, Panel, QueryState, Sev, Stat } from "../../components/ui";

export function CommandCentre() {
  const stats = useQuery({ queryKey: ["stats"], queryFn: () => api<Stats>("/api/stats"), staleTime: 10_000, refetchInterval: 15_000 });
  const events = useLive((s) => s.events);
  const p = stats.data?.pipeline;
  const restricted = !!stats.data?.pipeline_restricted;
  return (
    <div className="grid">
      <Panel title="Fleet and threats">
        <QueryState q={stats}>
          <div className="stats">
            <Stat label="open incidents" value={num(stats.data?.open_incidents)} tone={stats.data?.open_incidents ? "warn" : ""} />
            <Stat label="critical" value={num(stats.data?.critical_incidents)} tone={stats.data?.critical_incidents ? "bad" : ""} />
            <Stat label="events stored" value={restricted ? "operators only" : num(p?.total)} />
            <Stat label="processes seen" value={restricted ? "operators only" : num(p?.unique_procs)} />
            <Stat label="last event" value={restricted ? "operators only" : p?.last_seen ? ago(p.last_seen) : "–"} />
          </div>
        </QueryState>
      </Panel>
      <Panel title="Live alerts" aside={<span className="muted">{events.length} this session</span>}>
        {events.length === 0 ? <Empty>No alerts since you opened this workspace. New ones appear here as they arrive.</Empty> : (
          <ul className="feed">
            {events.slice(0, 12).map((e) => (
              <li key={`${e.seq}-${e.ref.comm}`}><Sev s={e.severity} /> <strong>{commLabel(e.ref.comm) || "unknown"}</strong> <span className="muted">{e.title}</span>
                {e.count > 1 && <span className="muted"> ×{e.count}</span>} <span className="muted right">{ago(e.ts)}</span></li>
            ))}
          </ul>
        )}
      </Panel>
    </div>
  );
}
