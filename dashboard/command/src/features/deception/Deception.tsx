import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Banner, Empty, Panel, QueryState, Tag } from "../../components/ui";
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
  const hits = d?.interactions.length ?? 0;
  return (
    <div className="grid">
      {d && hits > 0 && <Banner tone="bad" title={`${hits} touch${hits === 1 ? "" : "es"} on a decoy in the last 30 days`}>Nothing legitimate should open a decoy. Check the source machine below.</Banner>}
      <Panel wide title="Deception components">
        <QueryState q={q}>
          <div className="cards">
            {d?.components.map((c) => (
              <div key={c.name} className={c.live ? "card" : "card off"}>
                <h3><span className={c.live ? "dot" : "dot off"} aria-hidden />{c.name}</h3>
                <Tag tone={c.live ? "ok" : "warn"}>{c.live ? "running" : "not running"}</Tag>
                <p>{c.note}</p>
              </div>
            ))}
          </div>
        </QueryState>
      </Panel>
      <Panel wide title="Decoy assets" aside={<span className="muted">{d?.assets.length ?? 0}</span>}>
        <QueryState q={q}>
          {d?.note && <Empty>{d.note}</Empty>}
          {!d?.registry_readable && !d?.note && <Empty>The canary registry cannot be read right now.</Empty>}
          {d?.assets.length ? (
            <div className="tablewrap"><table className="data"><thead><tr><th>Decoy</th><th>Type</th><th>Where</th><th>State</th><th>Activity</th><th>Deployed</th></tr></thead>
              <tbody>{d.assets.map((a) => (
                <tr key={a.asset_id}><td><strong>{a.description || a.asset_id}</strong></td><td><Tag>{a.kind}</Tag></td><td className="muted">{a.target}</td><td><Tag tone="ok">{a.state}</Tag></td>
                  <td>{a.hit_count} hit{a.hit_count === 1 ? "" : "s"}, last <span className="when-line">{when(a.last_hit)}</span></td><td className="when-line">{when(a.created_at)}</td></tr>
              ))}</tbody></table></div>
          ) : (d?.registry_readable && !d?.note ? <Empty>No decoy assets are deployed.</Empty> : null)}
        </QueryState>
      </Panel>
      <Panel wide title="Interaction history" aside={<span className="muted">last 30 days</span>}>
        <QueryState q={q}>
          {d?.hits_error && <p role="alert" className="muted">{d.hits_error}</p>}
          {d?.interactions.length ? (
            <ol className="timeline">
              {d.interactions.map((h) => (
                <li key={h.event_id}><div className="rec"><div className="what"><strong>{h.asset}</strong> <Tag tone="bad">{h.method || "hit"}</Tag></div><div className="when">{h.at} UTC</div>
                  <div className="sub">from {h.source || "unknown"}{h.comm ? ` (${commLabel(h.comm)})` : ""} · event {h.event_id}</div></div></li>
              ))}
            </ol>
          ) : <Empty>No one has touched a decoy in this period.</Empty>}
        </QueryState>
      </Panel>
    </div>
  );
}
