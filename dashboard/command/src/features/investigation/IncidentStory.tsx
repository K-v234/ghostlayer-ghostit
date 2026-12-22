import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../../lib/api";
import type { IncidentStory as Story } from "../../lib/types";
import { Panel, QueryState, Tag } from "../../components/ui";

/** The story of one incident, built by the server only from recorded facts. Anything the record does not hold is listed as unknown. */
const VERDICTS: [string, string][] = [["true_positive", "Real attack"], ["false_positive", "False alarm"], ["unknown", "Not sure"]];

/** A named person's judgement on the incident. The server records who gave it; it is the label the learning loop works from. */
function IncidentVerdict({ incidentId, current }: { incidentId: string; current: Story["incident_verdict"] }) {
  const qc = useQueryClient();
  const m = useMutation({
    mutationFn: (v: string) => api<unknown>(`/api/incidents/${encodeURIComponent(incidentId)}/verdict`, { method: "POST", body: JSON.stringify({ verdict: v }) }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["incident-story", incidentId] }),
  });
  return (
    <div className="actions" aria-label="Incident verdict">
      {current && <p><Tag tone={current.verdict === "true_positive" ? "bad" : "ok"}>{current.verdict.replace("_", " ")}</Tag> <span className="muted">judged by {current.verdict_by}</span></p>}
      <span className="muted">{current ? "Change the verdict:" : "Was this a real attack?"}</span>{" "}
      {VERDICTS.map(([v, label]) => <button key={v} data-verdict={v} disabled={m.isPending} onClick={() => m.mutate(v)}>{label}</button>)}
      {m.error && <p className="empty error" role="alert">{(m.error as Error).message}</p>}
    </div>
  );
}

export function IncidentStory({ incidentId, onClose }: { incidentId: string; onClose: () => void }) {
  const q = useQuery({ queryKey: ["incident-story", incidentId], queryFn: () => api<Story>(`/api/incidents/${encodeURIComponent(incidentId)}/explain`), staleTime: 30_000, retry: false });
  const s = q.data;
  return (
    <Panel wide title={s?.headline ?? "Incident story"} aside={<button className="link" onClick={onClose}>Close</button>}>
      <QueryState q={q}>
        {s && (
          <div className="story">
            {s.narrative.map((p, i) => <p key={i}>{p}</p>)}
            {s.response?.verdict && <p><Tag tone={s.response.verdict === "true_positive" ? "bad" : "ok"}>verdict: {s.response.verdict}</Tag> <span className="muted">recorded by {s.response.verdict_by}</span></p>}
            <IncidentVerdict incidentId={incidentId} current={s.incident_verdict ?? null} />
            {s.timeline.length > 0 && (
              <>
                <h3>Timeline</h3>
                <ol className="list" aria-label="Timeline">
                  {s.timeline.map((t, i) => <li key={i}><span className="muted">{t.at.replace("T", " ").replace("+00:00", " UTC")}</span> {t.what}</li>)}
                </ol>
              </>
            )}
            {s.gaps.length > 0 && (
              <>
                <h3>Not known or not yet done</h3>
                <ul className="list" aria-label="Gaps">{s.gaps.map((g, i) => <li key={i}>{g}</li>)}</ul>
              </>
            )}
          </div>
        )}
      </QueryState>
    </Panel>
  );
}
