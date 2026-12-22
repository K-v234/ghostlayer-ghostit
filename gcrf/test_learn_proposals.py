import os, sys, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "detection")]
import learn_proposals as L

fails = 0
def chk(c, m):
    global fails
    print(("ok   " if c else "FAIL ") + m); fails += 0 if c else 1
now = time.time()
def row(v, who, rule="C10_IDENTITY", host="web1", tenant="acme", age=1):
    return {"tenant_id": tenant, "features": {"rule": rule, "host": host}, "verdict": v, "verdict_by": who, "verdict_at": now - age * 86400, "outcome_id": "x"}
fp3 = [row("false_positive", "a"), row("false_positive", "b"), row("false_positive", "a")]
r = L.propose(fp3, now)
chk(len(r["drafts"]) == 1 and r["drafts"][0]["machine"] == "web1" and r["drafts"][0]["owner"].startswith("REPLACE"), "three false positives by two people give one draft")
chk(L.propose(fp3[:2], now)["drafts"] == [], "too few cases: nothing")
chk(L.propose([row("false_positive", "a")] * 3, now)["drafts"] == [], "one person only: nothing")
chk(L.propose([row("false_positive", "a", age=90), row("false_positive", "b", age=91), row("false_positive", "a", age=92)], now)["drafts"] == [], "stale verdicts: nothing")
m = L.propose(fp3 + [row("true_positive", "a", host="db1")], now)
chk(m["drafts"] == [] and m["needs_review"], "a true positive anywhere for tenant+rule blocks the draft and flags a review")
chk(L.propose([row("false_positive", w, rule="C15_EVT_RANSOMWARE") for w in "aba"], now)["drafts"] == [], "protected rule never proposed")
chk(L.propose([row("false_positive", w, tenant="") for w in "aba"], now)["drafts"] == [], "no tenant: nothing")
chk(L.propose([row("unknown", w) for w in "aba"], now)["drafts"] == [], "unknown verdicts are not evidence")
chk(L.propose([dict(r_, features={"host": "web1"}) for r_ in fp3], now)["drafts"] == [], "no rule id in the case: nothing")
import suppression as S
chk(S._entry_problem(r["drafts"][0].copy() | {"owner": "ops"}) is None, "a draft passes the suppression entry checks once an owner is set")
print("FAILED %d" % fails if fails else "ALL PASSED"); sys.exit(1 if fails else 0)
