"""Did learning help? A read-only report from stored facts. It never changes anything and claims no improvement it cannot show.

For every suppression entry (a rule a tenant chose to stop alerting on) it compares the incidents per day that rule produced for that tenant in the
window BEFORE the entry started with the window since, and lists any real attack judged on that rule AFTER the entry started (which would mean the
suppression hid something). It also reports how many recent incidents have a human verdict at all: with few verdicts the loop has nothing to learn from.

Honest limits: a drop can also come from a quieter week; the report says how many days it looked at and says "too early" under MIN_DAYS_AFTER.
Incidents are only created from alerts that were NOT suppressed, so the incident count is the number of things a person had to look at."""
import time
from collections import defaultdict

MIN_DAYS_AFTER = 7
DAY = 86400.0


def _ts(x):
    return x.timestamp() if hasattr(x, "timestamp") else float(x or 0)


def _entry_ts(s):
    return time.mktime(time.strptime(s, "%Y-%m-%dT%H:%M:%SZ")) - time.timezone


def measure(incidents, entries, verdicts, now=None, window_days=14):
    """incidents: dicts {incident_id, tenant_id, created_at, rules: [..]}; entries: suppression entries (tenant, rule, created, optional machine);
    verdicts: dicts {incident_id, tenant_id, rules: [..], verdict, verdict_at}. Returns {"coverage": {...}, "entries": [...]}."""
    now = time.time() if now is None else now
    win = window_days * DAY
    recent = [i for i in incidents if now - _ts(i["created_at"]) <= win]
    judged_ids = {v.get("incident_id") for v in verdicts if v.get("verdict") in ("true_positive", "false_positive")}
    judged = [i for i in recent if i["incident_id"] in judged_ids]
    cov = {"window_days": window_days, "incidents": len(recent), "with_verdict": len(judged),
           "share": round(len(judged) / len(recent), 2) if recent else None}
    by_rule = defaultdict(list)
    for i in incidents:
        for r in set(i.get("rules") or []):
            by_rule[(i["tenant_id"], r)].append(_ts(i["created_at"]))
    out = []
    for e in entries:
        t0 = _entry_ts(e["created"])
        key = (e["tenant"], e["rule"])
        times = by_rule.get(key, [])
        before = [x for x in times if t0 - win <= x < t0]
        after_days = max(0.0, min(window_days, (now - t0) / DAY))
        after = [x for x in times if t0 <= x <= now and x >= now - after_days * DAY]
        row = {"id": e.get("id"), "tenant": e["tenant"], "rule": e["rule"], "started": e["created"],
               "before_per_day": round(len(before) / window_days, 2), "after_per_day": round(len(after) / after_days, 2) if after_days >= 1 else None,
               "days_observed_after": round(after_days, 1)}
        real_after = [v for v in verdicts if v.get("verdict") == "true_positive" and v.get("tenant_id") == e["tenant"]
                      and e["rule"] in (v.get("rules") or []) and _ts(v.get("verdict_at")) >= t0]
        row["real_attacks_after"] = len(real_after)
        if real_after:
            row["status"] = "REVIEW: a real attack was judged on this rule after the suppression began"
        elif after_days < MIN_DAYS_AFTER:
            row["status"] = "too early: fewer than %d days since the entry began" % MIN_DAYS_AFTER
        elif row["after_per_day"] is not None and row["after_per_day"] < row["before_per_day"]:
            row["status"] = "fewer incidents to look at; no real attack judged on this rule since"
        else:
            row["status"] = "no drop in incidents"
        out.append(row)
    return {"coverage": cov, "entries": out}


def render(rep):
    c = rep["coverage"]
    lines = ["incidents in the last %d days: %d, with a human verdict: %d%s" % (
        c["window_days"], c["incidents"], c["with_verdict"], (" (%d%%)" % round(100 * c["share"])) if c["share"] is not None else "")]
    if not rep["entries"]:
        lines.append("no suppression entries: nothing to compare yet")
    for r in rep["entries"]:
        lines.append("%s %s/%s: before %.2f/day, after %s/day over %.1f days, real attacks after: %d -> %s" % (
            r["id"], r["tenant"], r["rule"], r["before_per_day"], "n/a" if r["after_per_day"] is None else "%.2f" % r["after_per_day"],
            r["days_observed_after"], r["real_attacks_after"], r["status"]))
    return "\n".join(lines)
