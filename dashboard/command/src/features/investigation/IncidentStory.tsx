import { useQuery } from "@tanstack/react-query";
import { api } from "../../lib/api";
import type { IncidentStory as Story } from "../../lib/types";
import { Panel, QueryState, Tag } from "../../components/ui";

/** The story of one incident, built by the server only from recorded facts. Anything the record does not hold is listed as unknown. */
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
