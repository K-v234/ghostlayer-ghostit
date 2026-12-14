"""History-aware decisions (item 7): what happened the last times, read from response_outcomes (outcome memory).
Bounded by design. History can (1) annotate a proposal so the approver sees the track record, and (2) withhold the AUTOMATIC proposal
for an incident technique that humans have repeatedly labelled a false positive here and never confirmed (GCRF_HISTORY_MIN_FALSE, default 5;
GCRF_HISTORY_SUPPRESS=off disables). It never isolates anything and never touches an operator's or the engine's proposal; the withheld
incident stays open and an operator can still propose it by hand. Every withholding is audited once per incident."""
import os

NORMAL, NOISY, PROVEN = "normal", "noisy", "proven"


def _min_false():
    try:
        return max(2, int(os.environ.get("GCRF_HISTORY_MIN_FALSE", "5")))
    except ValueError:
        return 5


def suppression_enabled():
    return os.environ.get("GCRF_HISTORY_SUPPRESS", "on").strip().lower() != "off"


def advise(c, tenant, endpoint, technique=None):
    """Counts of earlier cases (this tenant, this technique when given) and the advice they support."""
    if technique:
        rows = c.execute("SELECT verdict, count(*) AS n FROM response_outcomes WHERE tenant_id = %s AND features ->> 'technique' = %s "
                         "AND outcome <> 'pending' GROUP BY verdict", (tenant, technique)).fetchall()
    else:
        rows = c.execute("SELECT verdict, count(*) AS n FROM response_outcomes WHERE tenant_id = %s AND endpoint_id = %s "
                         "AND outcome <> 'pending' GROUP BY verdict", (tenant, endpoint)).fetchall()
    n = {r["verdict"]: r["n"] for r in rows}
    tp, fp, unk = n.get("true_positive", 0), n.get("false_positive", 0), n.get("unknown", 0)
    unlabeled = n.get(None, 0)
    recent = c.execute("SELECT count(*) AS n FROM response_outcomes WHERE tenant_id = %s AND endpoint_id = %s "
                       "AND outcome IN ('isolated', 'released') AND created_at > now() - interval '30 days'", (tenant, endpoint)).fetchone()["n"]
    h = {"technique": technique, "cases": tp + fp + unk + unlabeled, "true_positive": tp, "false_positive": fp, "unknown": unk,
         "unlabeled": unlabeled, "endpoint_isolations_30d": recent, "advice": NORMAL, "note": ""}
    scope = ("%s here" % technique) if technique else "this endpoint"
    if technique and tp == 0 and fp >= _min_false():
        h["advice"] = NOISY
        h["note"] = "%d earlier cases for %s were all labelled false positives, none confirmed" % (fp, technique)
    elif tp > 0 and tp > fp:
        h["advice"] = PROVEN
        h["note"] = "%d of %d labelled earlier cases for %s were confirmed attacks" % (tp, tp + fp, scope)
    elif tp + fp > 0:
        h["note"] = "earlier labelled cases for %s: %d confirmed, %d false alarms" % (scope, tp, fp)
    if recent:
        h["note"] = (h["note"] + "; " if h["note"] else "") + "this endpoint was isolated %d time(s) in the last 30 days" % recent
    return h


def withheld_before(c, incident_id):
    return c.execute("SELECT 1 FROM command_audit WHERE event = 'isolation_withheld_by_history' AND detail ->> 'incident_id' = %s LIMIT 1",
                     (incident_id,)).fetchone() is not None


def table(c, tenant=None):
    q = ("SELECT tenant_id, features ->> 'technique' AS technique, count(*) AS cases, "
         "count(*) FILTER (WHERE verdict = 'true_positive') AS tp, count(*) FILTER (WHERE verdict = 'false_positive') AS fp, "
         "count(*) FILTER (WHERE verdict IS NULL AND outcome <> 'pending') AS unlabeled FROM response_outcomes")
    p = []
    if tenant:
        q += " WHERE tenant_id = %s"; p.append(tenant)
    return c.execute(q + " GROUP BY 1, 2 ORDER BY 1, 3 DESC", p).fetchall()
