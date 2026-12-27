"""Reflection cycle: the organism looking at its own learning loop, on a schedule. READ-ONLY. It trains nothing, signs nothing, changes no policy, model or
threshold and approves nothing. It answers four questions from stored facts and says what is blocking learning:
  1. How many human verdicts exist, per tenant, from how many different people, and how recent?
  2. Which suppression entries would the loop DRAFT (learn_proposals, approved-only; a person still reads and two approvers still sign)?
  3. How many reviewed labels would feed a model candidate (model_pipeline/gie/feedback.py rules: reviewer and evidence required, caps, quarantine)?
  4. Did earlier learning help (learn_measure: incidents per day before and after a suppression entry)?
It also evaluates the retrain trigger from the owner's numbers (GCRF_RETRAIN_MIN_GAP_DAYS, GCRF_RETRAIN_SCHEDULE_DAYS, GCRF_RETRAIN_MIN_NEW_REVIEWED). A missing
number means "blocked", never a default. `build_candidate` is advice for a person; nothing here builds one.
Output: a JSON report, a text summary, and Prometheus samples (ghostit_reflect_*) so a stopped or blocked loop is visible (alert OrganismNotReflecting).
Run: python -m gcrf.reflect [--json|--prom|--text]   (inside the gcrf container; scripts/reflect.sh writes the files on the host)."""
import json
import os
import sys
import time
from collections import defaultdict

from . import gie_feedback as GF, incident_verdicts as IV, learn_measure as LM, learn_proposals as LP

REAL = ("true_positive", "false_positive")


def _ts(x):
    """Seconds since 1970 from a datetime, a number or an ISO string; anything unreadable counts as 0 (unknown), never raises."""
    try:
        if isinstance(x, str):
            from datetime import datetime, timezone
            d = datetime.fromisoformat(x.replace("Z", "+00:00"))
            return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
        return LM._ts(x)
    except (ValueError, TypeError, OverflowError):
        return 0.0


def _policy_entries(path):
    if not path:
        return []
    try:
        with open(path) as fh:
            return (json.load(fh).get("policy") or {}).get("entries") or []
    except (OSError, ValueError):
        return []


def _num(env, name):
    v = env.get(name)
    try:
        return float(v) if v not in (None, "") else None
    except ValueError:
        return None


def reflect(cn, now=None, env=None, window_days=14):
    now = time.time() if now is None else now
    env = os.environ if env is None else env
    rep = {"ts": now, "tenants": {}, "blockers": [], "drafts": [], "needs_review": [], "measure": {}, "retrain": {}, "authority": "read-only; nothing here trains, signs or changes behaviour"}
    vrows = [dict(r) for r in cn.execute("SELECT tenant_id, incident_id, verdict, verdict_by, verdict_at FROM incident_verdicts").fetchall()]
    per = defaultdict(lambda: {"verdicts": 0, "by_verdict": defaultdict(int), "reviewers": set(), "newest": 0.0})
    for r in vrows:
        t = per[r["tenant_id"]]
        t["verdicts"] += 1
        t["by_verdict"][r["verdict"]] += 1
        if r.get("verdict_by"):
            t["reviewers"].add(r["verdict_by"])
        t["newest"] = max(t["newest"], _ts(r.get("verdict_at")))
    new_reviewed = 0
    for tenant in sorted(per):
        p = per[tenant]
        g = GF.report(cn, tenant)
        rep["tenants"][tenant] = {"verdicts": p["verdicts"], "by_verdict": dict(p["by_verdict"]), "reviewers": len(p["reviewers"]),
                                  "newest_verdict_age_days": round((now - p["newest"]) / 86400, 1) if p["newest"] else None,
                                  "labels_accepted": g["accepted"], "labels": g["labels"], "quarantined_reviewers": g["quarantined_reviewers"]}
        new_reviewed += g["accepted"]
        if len(p["reviewers"]) < 2:
            rep["blockers"].append("tenant %s: only %d reviewer(s); the GIE feedback rules quarantine a single reviewer once 10 or more labels exist, so a model candidate needs at least 2" % (tenant, len(p["reviewers"])))
        if g["quarantined_reviewers"]:
            rep["blockers"].append("tenant %s: reviewer(s) quarantined by the poisoning guard: %s" % (tenant, ",".join(g["quarantined_reviewers"])))
    if not vrows:
        rep["blockers"].append("no human verdicts recorded: the loop has nothing to learn from")
    rows = IV.learning_rows(cn)
    lp = LP.propose(rows, now=now)
    rep["drafts"], rep["needs_review"] = lp["drafts"], lp["needs_review"]
    incs = [{"incident_id": r["incident_id"], "tenant_id": r["tenant_id"], "created_at": r["created_at"], "rules": list(r["rules"] or [])}
            for r in cn.execute("SELECT i.incident_id, i.tenant_id, i.created_at, array_agg(DISTINCT split_part(a.comm, ':', 2)) FILTER (WHERE a.comm LIKE 'detection:%%') AS rules "
                                "FROM incidents i LEFT JOIN alerts a ON a.incident_id = i.incident_id GROUP BY i.incident_id, i.tenant_id, i.created_at").fetchall()]
    vs = [{"incident_id": r["incident_id"], "tenant_id": r["tenant_id"], "rules": [], "verdict": r["verdict"], "verdict_at": r["verdict_at"]} for r in vrows]
    rep["measure"] = LM.measure(incs, _policy_entries(env.get("GCRF_REFLECT_POLICY", "")), vs, now=now, window_days=window_days)
    cov = rep["measure"]["coverage"]
    gap, sched, minnew = _num(env, "GCRF_RETRAIN_MIN_GAP_DAYS"), _num(env, "GCRF_RETRAIN_SCHEDULE_DAYS"), _num(env, "GCRF_RETRAIN_MIN_NEW_REVIEWED")
    from . import gie_feedback as _g
    rep["retrain"] = _g._fb().retrain_trigger({"new_reviewed_labels": new_reviewed}, now, schedule_days=sched, min_new_reviewed=minnew, min_gap_days=gap)
    if rep["retrain"].get("blocked"):
        rep["blockers"].append("retrain policy not set by the owner: " + "; ".join(rep["retrain"]["reasons"]))
    if cov.get("incidents") and (cov.get("share") or 0) == 0:
        rep["blockers"].append("incidents exist but none has a human verdict in the last %d days" % cov["window_days"])
    return rep


def _lab(s):
    return "".join(c if c.isalnum() or c in "_.-:" else "_" for c in str(s))[:80]


def prom(rep):
    L = ["# HELP ghostit_reflect_last_run_timestamp_seconds when the reflection cycle last completed", "# TYPE ghostit_reflect_last_run_timestamp_seconds gauge",
         "ghostit_reflect_last_run_timestamp_seconds %d" % int(rep["ts"]),
         "# HELP ghostit_reflect_blockers number of things blocking the learning loop (see the report)", "# TYPE ghostit_reflect_blockers gauge",
         "ghostit_reflect_blockers %d" % len(rep["blockers"]),
         "# HELP ghostit_reflect_drafts suppression entries the loop would draft for a person to review", "# TYPE ghostit_reflect_drafts gauge",
         "ghostit_reflect_drafts %d" % len(rep["drafts"]),
         "# HELP ghostit_reflect_needs_review mixed-verdict groups a person should look at", "# TYPE ghostit_reflect_needs_review gauge",
         "ghostit_reflect_needs_review %d" % len(rep["needs_review"]),
         "# HELP ghostit_reflect_retrain_blocked 1 if the owner has not set the retrain policy", "# TYPE ghostit_reflect_retrain_blocked gauge",
         "ghostit_reflect_retrain_blocked %d" % (1 if rep["retrain"].get("blocked") else 0),
         "# HELP ghostit_reflect_build_candidate 1 if the policy says a candidate may be built (advice only)", "# TYPE ghostit_reflect_build_candidate gauge",
         "ghostit_reflect_build_candidate %d" % (1 if rep["retrain"].get("build_candidate") else 0),
         "# HELP ghostit_reflect_verdicts human verdicts per tenant and kind", "# TYPE ghostit_reflect_verdicts gauge"]
    for t, d in sorted(rep["tenants"].items()):
        for v, n in sorted(d["by_verdict"].items()):
            L.append('ghostit_reflect_verdicts{tenant="%s",verdict="%s"} %d' % (_lab(t), _lab(v), n))
    L += ["# HELP ghostit_reflect_reviewers distinct reviewers per tenant", "# TYPE ghostit_reflect_reviewers gauge"]
    L += ['ghostit_reflect_reviewers{tenant="%s"} %d' % (_lab(t), d["reviewers"]) for t, d in sorted(rep["tenants"].items())]
    L += ["# HELP ghostit_reflect_labels_accepted reviewed labels that pass the GIE feedback rules, per tenant", "# TYPE ghostit_reflect_labels_accepted gauge"]
    L += ['ghostit_reflect_labels_accepted{tenant="%s"} %d' % (_lab(t), d["labels_accepted"]) for t, d in sorted(rep["tenants"].items())]
    share = rep["measure"].get("coverage", {}).get("share")
    if share is not None:
        L += ["# HELP ghostit_reflect_verdict_coverage_ratio share of recent incidents that have a human verdict", "# TYPE ghostit_reflect_verdict_coverage_ratio gauge",
              "ghostit_reflect_verdict_coverage_ratio %s" % share]
    return "\n".join(L) + "\n"


def text(rep):
    out = ["Reflection cycle (read-only): %d tenant(s), %d blocker(s), %d draft(s), %d to review" % (len(rep["tenants"]), len(rep["blockers"]), len(rep["drafts"]), len(rep["needs_review"]))]
    for t, d in sorted(rep["tenants"].items()):
        out.append("  %s: %d verdicts by %d reviewer(s), %d reviewed labels pass" % (t, d["verdicts"], d["reviewers"], d["labels_accepted"]))
    out += ["  BLOCKER: " + b for b in rep["blockers"]]
    out.append("  retrain trigger: " + ("blocked (%s)" % "; ".join(rep["retrain"].get("reasons", [])) if rep["retrain"].get("blocked") else ("build a candidate: " if rep["retrain"].get("build_candidate") else "no trigger: ") + "; ".join(rep["retrain"].get("reasons", []))))
    out.append(LM.render(rep["measure"]))
    return "\n".join(out)


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for sub in ("db", "detection"):
        p = os.path.join(here, sub)
        if os.path.isdir(p) and p not in sys.path:
            sys.path.insert(0, p)
    import ghostit_db
    with ghostit_db.connect() as cn:
        rep = reflect(cn)
    if "--json" in argv:
        print(json.dumps(rep, indent=2, default=str))
    elif "--prom" in argv:
        sys.stdout.write(prom(rep))
    else:
        print(text(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
