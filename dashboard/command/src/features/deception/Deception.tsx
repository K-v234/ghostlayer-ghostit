import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Empty, Panel, QueryState, Tag } from "../../components/ui";
import { commLabel } from "../../lib/format";

interface Asset { asset_id: string; kind: string; description: string; target: string; state: string; created_at: string | null; hit_count: number; last_hit: string | null }
interface Component { name: string; live: boolean; note: string }
interface Interaction { event_id: number; at: string; asset: string; source: string; comm: string; method: string }
export interface DeceptionOverview {
  assets: Asset[]; components: Component[]; interactions: Interaction[];
  registry_readable: boolean; hits_error: string | null; note: string | null;
}

const when = (t: string | null) => (t ? t.slice(0, 19).replace("T", " ") + " UTC" : "never");

export function Deception() {
  const q = useQuery({ queryKey: ["deception"], queryFn: () => api<DeceptionOverview>("/api/v2/deception/overview"), staleTime: 10_000, refetchInterval: 15_000 });
  const d = q.data;
  return (
    <div className="grid">
      <Panel title="Deception components">
        <QueryState q={q}>
          <ul className="list">
            {d?.components.map((c) => (
              <li key={c.name}><strong>{c.name}</strong> <Tag tone={c.live ? "ok" : "warn"}>{c.live ? "running" : "not running"}</Tag>
                <div className="muted">{c.note}</div></li>
            ))}
          </ul>
        </QueryState>
      </Panel>
      <Panel title="Decoy assets" aside={<span className="muted">{d?.assets.length ?? 0}</span>}>
        <QueryState q={q}>
          {d?.note && <Empty>{d.note}</Empty>}
          {!d?.registry_readable && !d?.note && <Empty>The canary registry cannot be read right now.</Empty>}
          {d?.assets.length ? (
            <ul className="list">
              {d.assets.map((a) => (
                <li key={a.asset_id}><strong>{a.description || a.asset_id}</strong> <Tag>{a.kind}</Tag> <Tag tone="ok">{a.state}</Tag>
                  <div className="muted">{a.target} · deployed {when(a.created_at)} · {a.hit_count} hit{a.hit_count === 1 ? "" : "s"}, last {when(a.last_hit)}</div></li>
              ))}
            </ul>
          ) : (d?.registry_readable && !d?.note ? <Empty>No decoy assets are deployed.</Empty> : null)}
        </QueryState>
      </Panel>
      <Panel wide title="Interaction history" aside={<span className="muted">last 30 days</span>}>
        <QueryState q={q}>
          {d?.hits_error && <p role="alert" className="muted">{d.hits_error}</p>}
          {d?.interactions.length ? (
            <ul className="list">
              {d.interactions.map((h) => (
                <li key={h.event_id}><strong>{h.asset}</strong> <Tag tone="bad">{h.method || "hit"}</Tag>
                  <div className="muted">{h.at} UTC · from {h.source || "unknown"}{h.comm ? ` (${commLabel(h.comm)})` : ""} · event {h.event_id}</div></li>
              ))}
            </ul>
          ) : <Empty>No one has touched a decoy in this period.</Empty>}
        </QueryState>
      </Panel>
    </div>
  );
}
