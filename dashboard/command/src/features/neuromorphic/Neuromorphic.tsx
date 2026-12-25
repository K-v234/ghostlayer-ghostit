import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Banner, Empty, Kv, Panel, QueryState, Tag } from "../../components/ui";

type Method = { key: string; name: string; auroc_vs_benign_controls: number; auroc_vs_ordinary: number; fpr_benign_controls: number; fpr_ordinary: number; runs_detected: number; ms_per_bucket: number };
type Overview = {
  available: boolean; note?: string; runtime: { wired: boolean; raises_alerts: boolean; note: string };
  source?: string; model?: { version: string; sha256: string; reservoir_neurons: number; input_features: number; promoted: boolean };
  runs?: { adversarial: number; benign_controls: number }; methods?: Method[];
  cost?: { ms_per_bucket: number; peak_rss_mb: number; firing_rate: number };
  decision?: { promote: boolean; rule: string; reasons: string[] };
  caveats?: string[];
  other_models?: { source: string; rows: { name: string; auroc_vs_benign_controls: number; auroc_vs_ordinary: number; runs_detected: number }[]; note: string };
  what_detects?: { source: string; items: string[] };
};

const f3 = (n: number) => n.toFixed(3);

export function Neuromorphic() {
  const q = useQuery({ queryKey: ["neuromorphic"], queryFn: () => api<Overview>("/api/v2/neuromorphic/overview"), staleTime: 10_000, refetchInterval: 60_000 });
  const d = q.data;
  const best = d?.methods ? Math.max(...d.methods.map((m) => m.auroc_vs_benign_controls)) : 0;
  return (
    <div className="grid">
    <QueryState q={q}>
      {d && !d.available && (<Panel title="Neuromorphic intelligence" wide><Empty>The evaluation evidence cannot be read right now.</Empty><p>{d.runtime.note}</p></Panel>)}
      {d && d.available && d.model && d.decision && d.methods && d.cost && d.runs && (<>
        <Banner tone={d.decision.promote ? "ok" : "warn"} title={d.decision.promote ? "Result: promote" : "Result: do not promote"}>{d.runtime.note}</Banner>
        <Panel title="Status" aside={<Tag tone="warn">not promoted</Tag>}>
          <Kv items={[["Model", d.model.version], ["Reservoir neurons", String(d.model.reservoir_neurons)], ["Input features", String(d.model.input_features)], ["sha256", <code key="h">{d.model.sha256.slice(0, 12)}</code>]]} />
          <p className="muted note">{d.source}</p>
        </Panel>
        <Panel title="Decision">
          <p><strong>Rule:</strong> {d.decision.rule}</p>
          <p><strong>Result:</strong> {d.decision.promote ? "promote" : "do not promote"}</p>
          <ul className="bullets">{d.decision.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
        </Panel>
        <Panel title="Measured results" aside={<span>{d.runs.adversarial} adversarial runs, {d.runs.benign_controls} benign controls</span>} wide>
          <div className="tablewrap"><table className="data">
            <thead><tr><th>Method</th><th>AUROC vs benign controls</th><th className="num">AUROC vs ordinary</th><th className="num">False positives</th><th className="num">Runs detected</th><th className="num">ms per bucket</th></tr></thead>
            <tbody>{d.methods.map((m) => (
              <tr key={m.key} className={m.auroc_vs_benign_controls === best ? "best" : ""}><td><strong>{m.name}</strong></td>
                <td><span className="meter" aria-hidden><i style={{ width: `${Math.round(Math.max(0, m.auroc_vs_benign_controls - 0.5) * 200)}%` }} /></span><span className="when-line">{f3(m.auroc_vs_benign_controls)}</span></td>
                <td className="num">{f3(m.auroc_vs_ordinary)}</td><td className="num">{f3(Math.max(m.fpr_benign_controls, m.fpr_ordinary))}</td><td className="num">{m.runs_detected} of {d.runs!.adversarial}</td><td className="num">{m.ms_per_bucket}</td></tr>
            ))}</tbody>
          </table></div>
          <p className="muted note">Cost of the reservoir: {d.cost.ms_per_bucket} ms per bucket, peak {d.cost.peak_rss_mb} MB, firing rate {d.cost.firing_rate}. 0.5 AUROC is chance; the bar shows the distance above it. Best method highlighted.</p>
        </Panel>
        {d.caveats && (<Panel title="Caveats"><ul className="bullets">{d.caveats.map((c, i) => <li key={i}>{c}</li>)}</ul></Panel>)}
        {d.what_detects && (<Panel title="What actually detects these workloads">
          <p className="muted">{d.what_detects.source}</p>
          <ul className="bullets">{d.what_detects.items.map((t, i) => <li key={i}>{t}</li>)}</ul>
        </Panel>)}
        {d.other_models && (<Panel title="Other models (same labelled runs)" wide>
          <p className="muted">{d.other_models.source}</p>
          <div className="tablewrap"><table className="data"><thead><tr><th>Model</th><th className="num">AUROC vs benign controls</th><th className="num">AUROC vs ordinary</th><th className="num">Runs detected</th></tr></thead>
            <tbody>{d.other_models.rows.map((r) => <tr key={r.name}><td><strong>{r.name}</strong></td><td className="num">{f3(r.auroc_vs_benign_controls)}</td><td className="num">{f3(r.auroc_vs_ordinary)}</td><td className="num">{r.runs_detected}</td></tr>)}</tbody></table></div>
          <p className="muted note">{d.other_models.note}</p>
        </Panel>)}
      </>)}
    </QueryState>
    </div>
  );
}
