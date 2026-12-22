"""Learning loop, approved-only: turns named humans' verdicts on past response cases (response_outcomes) into DRAFT suppression entries.

Nothing here changes how the platform behaves. A draft is plain data that a person reads; it becomes active only if two approvers sign a policy
file containing it (detection/suppression.py). The proposer never signs, never writes to the policy, never suggests anything for a rule or
technique that has ever had a true positive, and never proposes for protected rule families.

A draft needs ALL of: at least MIN_CASES decided verdicts for one (tenant, rule, host), every one false_positive, at least MIN_PEOPLE different
people who gave verdicts, the newest verdict within the last RECENT_DAYS, and no true positive for that tenant+rule anywhere in the history.
`needs_review` lists groups that are mixed (some true, some false), because those are the cases a person should look at.
"""
import time
from collections import defaultdict

MIN_CASES = 3
MIN_PEOPLE = 2
RECENT_DAYS = 60
LIFETIME_DAYS = 30


def _ts(x):
    return x.timestamp() if hasattr(x, "timestamp") else float(x or 0)


def propose(rows, now=None, suppression_module=None):
    """rows: dicts with tenant_id, features(dict), verdict, verdict_by, verdict_at, outcome_id.
    Returns {"drafts": [entry dicts], "needs_review": [group summaries]}."""
    if suppression_module is None:
        import suppression as suppression_module  # detection/suppression.py
    now = time.time() if now is None else now
    groups, true_pos = defaultdict(list), set()
    for r in rows:
        f = r.get("features") or {}
        rule = f.get("rule") or ""
        if r.get("verdict") not in ("true_positive", "false_positive") or not r.get("tenant_id") or not rule:
            continue
        if r["verdict"] == "true_positive":
            true_pos.add((r["tenant_id"], rule))
        groups[(r["tenant_id"], rule, f.get("host") or "")].append(r)
    drafts, review = [], []
    for (tenant, rule, host), rs in sorted(groups.items()):
        verdicts = {r["verdict"] for r in rs}
        people = {r.get("verdict_by") for r in rs if r.get("verdict_by")}
        if (tenant, rule) in true_pos:
            if "false_positive" in verdicts:
                review.append({"tenant": tenant, "rule": rule, "host": host, "cases": len(rs),
                               "why": "mixed verdicts: this rule has had a real attack for this tenant, so no suppression is proposed"})
            continue
        newest = max(_ts(r.get("verdict_at")) for r in rs)
        if len(rs) < MIN_CASES or len(people) < MIN_PEOPLE or now - newest > RECENT_DAYS * 86400:
            continue
        if suppression_module.never_suppressible(rule):
            continue
        t0 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
        e = {"id": "learn-%s-%s" % (rule.lower(), (host or "all").lower())[:60], "tenant": tenant, "rule": rule, "owner": "REPLACE-WITH-OWNER",
             "reason": "%d cases judged false positive by %s" % (len(rs), ", ".join(sorted(people)))[:200],
             "created": t0, "expires": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now + LIFETIME_DAYS * 86400))}
        if host:
            e["machine"] = host
        drafts.append(e)
    return {"drafts": drafts, "needs_review": review}
