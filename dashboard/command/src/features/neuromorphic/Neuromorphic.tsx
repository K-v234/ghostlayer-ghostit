import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import { Empty, Panel, QueryState, Tag } from "../../components/ui";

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
  return (
    <QueryState q={q}>
      {d && !d.available && (<Panel title="Neuromorphic intelligence" wide><Empty>The evaluation evidence cannot be read right now.</Empty><p>{d.runtime.note}</p></Panel>)}
      {d && d.available && d.model && d.decision && d.methods && d.cost && d.runs && (<>
        <Panel title="Status" aside={<Tag tone="warn">not promoted</Tag>} wide>
          <p><strong>{d.model.version}</strong>: {d.model.reservoir_neurons} neurons, {d.model.input_features} input features, sha256 {d.model.sha256.slice(0, 12)}</p>
          <p>{d.runtime.note}</p>
          <p>{d.source}</p>
        </Panel>
        <Panel title="Decision" wide>
          <p><strong>Rule:</strong> {d.decision.rule}</p>
          <p><strong>Result:</strong> {d.decision.promote ? "promote" : "do not promote"}</p>
          <ul>{d.decision.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
        </Panel>
        <Panel title="Measured results" aside={<span>{d.runs.adversarial} adversarial runs, {d.runs.benign_controls} benign controls</span>} wide>
          <table>
            <thead><tr><th>Method</th><th>AUROC vs benign controls</th><th>AUROC vs ordinary</th><th>False positives</th><th>Runs detected</th><th>ms per bucket</th></tr></thead>
            <tbody>{d.methods.map((m) => (
              <tr key={m.key}><td>{m.name}</td><td>{f3(m.auroc_vs_benign_controls)}</td><td>{f3(m.auroc_vs_ordinary)}</td><td>{f3(Math.max(m.fpr_benign_controls, m.fpr_ordinary))}</td><td>{m.runs_detected} of {d.runs!.adversarial}</td><td>{m.ms_per_bucket}</td></tr>
            ))}</tbody>
          </table>
          <p>Cost of the reservoir: {d.cost.ms_per_bucket} ms per bucket, peak {d.cost.peak_rss_mb} MB, firing rate {d.cost.firing_rate}. 0.5 AUROC is chance.</p>
        </Panel>
        {d.caveats && (<Panel title="Caveats" wide><ul>{d.caveats.map((c, i) => <li key={i}>{c}</li>)}</ul></Panel>)}
        {d.other_models && (<Panel title="Other models (same labelled runs)" wide>
          <p>{d.other_models.source}</p>
          <ul>{d.other_models.rows.map((r) => <li key={r.name}>{r.name}: {f3(r.auroc_vs_benign_controls)} / {f3(r.auroc_vs_ordinary)}, runs detected {r.runs_detected}</li>)}</ul>
          <p>{d.other_models.note}</p>
        </Panel>)}
        {d.what_detects && (<Panel title="What actually detects these workloads" wide>
          <p>{d.what_detects.source}</p>
          <ul>{d.what_detects.items.map((t, i) => <li key={i}>{t}</li>)}</ul>
        </Panel>)}
      </>)}
    </QueryState>
  );
}
