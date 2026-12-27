"""Read-only bridge from incident_verdicts to the GIE reviewed-label rules (model_pipeline/gie/feedback.py logic).
The label rules live in one place: feedback.py is loaded by path so the control image needs no other model code. Nothing is written."""
import importlib.util
import os
import sys

_P = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "model_pipeline", "gie", "feedback.py")


def _fb():
    if "ghost_gie_feedback" in sys.modules:
        return sys.modules["ghost_gie_feedback"]
    spec = importlib.util.spec_from_file_location("ghost_gie_feedback", _P)
    m = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = m
    spec.loader.exec_module(m)
    return m


def rows(c, tenant):
    out = []
    for r in c.execute("SELECT incident_id, tenant_id, host, technique_id, verdict, verdict_by, verdict_at, verdict_note FROM incident_verdicts WHERE tenant_id = %s", (tenant,)).fetchall():
        r = dict(r)
        r["evidence"] = r.pop("verdict_note") or ""        # the analyst's note is the stored evidence
        r["verdict_at"] = str(r["verdict_at"])
        conf = [x["confirmed_by"] for x in c.execute("SELECT confirmed_by FROM incident_verdict_confirmations WHERE tenant_id = %s AND incident_id = %s",
                                                     (tenant, r["incident_id"])).fetchall()]
        r["confirmed_by"] = [x for x in conf if x and x != r.get("verdict_by")]       # another person than the one who judged
        out.append(r)
    return out


def alerts(c, tenant):
    """The alerts behind this tenant's reviewed incidents ({incident_id, comm, ts}), read-only. model_pipeline/gie/review_join.py uses them (comm is
    "behavioral-ai:<entity>" for the behavioural engine) to find the feature window each verdict is about in the review log (GHOST_REVIEW_LOG)."""
    return [dict(r) for r in c.execute("SELECT incident_id, comm, ts FROM alerts WHERE tenant_id = %s AND incident_id IN (SELECT incident_id FROM incident_verdicts WHERE tenant_id = %s)",
                                       (tenant, tenant)).fetchall()]


def report(c, tenant):
    accepted, rep = _fb().reviewed_labels(rows(c, tenant), tenant)
    rep["tenant_id"] = tenant
    rep["labels"] = {"malicious": sum(1 for a in accepted if a["label"] == "malicious"), "benign": sum(1 for a in accepted if a["label"] == "benign")}
    rep["note"] = "read-only report; a dataset can be built only for incidents whose windows are in the review log (GHOST_REVIEW_LOG on detection, then model_pipeline/gie/review_join.py); verdicts older than that log have no window"
    return rep
