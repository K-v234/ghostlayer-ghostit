import json, os, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from gcrf import autonomy as A
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

fails = 0
def chk(c, m):
    global fails
    print(("ok   " if c else "FAIL ") + m); fails += 0 if c else 1
d = tempfile.mkdtemp(); now = time.time()
def ts(t): return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
keys, trust = {}, {}
for n in ("alice", "bob"):
    k = Ed25519PrivateKey.generate(); keys[n] = k
    trust[n] = {"ed25519": k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()}
tp = os.path.join(d, "t.json"); json.dump(trust, open(tp, "w"))
E1 = {"id": "a1", "tenant": "acme", "endpoint": "srv1", "action": "isolate_network", "owner": "ops", "reason": "lab host, safe to auto isolate",
      "created": ts(now - 60), "expires": ts(now + 86400 * 10), "min_confidence": 0.8, "max_per_hour": 1}
def doc(entries, serial=1, who=("alice", "bob")):
    pol = {"version": 1, "serial": serial, "entries": [dict(x) for x in entries]}
    return {"policy": pol, "approvals": [{"signer": w, "sig": keys[w].sign(A.PREFIX + A.canonical(pol).encode()).hex()} for w in who]}
def policy(document):
    p = os.path.join(d, "p%d.json" % int(time.time() * 1e6)); json.dump(document, open(p, "w"))
    x = A.Policy(p, tp, os.path.join(d, "s%d" % int(time.time() * 1e6))); x.reload(); return x
P = {"source": "incident", "severity": "critical", "evidence": {"confidence": 0.9, "history": {"advice": "normal"}}}

x = policy(doc([E1])); e = x.entry_for("acme", "srv1")
chk(e is not None and A.decide(e, P, 0)[0], "signed entry, strong incident: approved")
chk(x.entry_for("acme", "srv2") is None and x.entry_for("other", "srv1") is None, "other endpoint or tenant: no entry")
chk(not A.decide(e, dict(P, source="operator"), 0)[0], "operator proposal is not automatic")
chk(not A.decide(e, dict(P, severity="high"), 0)[0], "severity below minimum")
chk(not A.decide(e, dict(P, evidence={"confidence": 0.5}), 0)[0], "confidence below minimum")
chk(not A.decide(e, dict(P, evidence={}), 0)[0], "missing confidence")
chk(not A.decide(e, dict(P, evidence={"confidence": 0.9, "history": {"advice": "noisy"}}), 0)[0], "noisy history stays with a human")
chk(not A.decide(e, P, 1)[0], "per-hour limit")
chk(not A.decide(None, P, 0)[0], "no entry")
chk(len(policy(doc([E1], who=("alice",))).entries) == 0, "one approver is not enough")
bad = doc([E1]); bad["policy"]["entries"][0]["endpoint"] = "srv9"
chk(len(policy(bad).entries) == 0, "tampered file refused")
for e2, why in [(dict(E1, endpoint="*"), "wildcard endpoint"), (dict(E1, action="release_isolation"), "other action"),
                (dict(E1, expires=ts(now + 86400 * 60)), "too long"), (dict(E1, min_confidence=0.2), "low confidence floor"),
                (dict(E1, max_per_hour=50), "huge rate"), (dict(E1, min_severity="low"), "low severity floor"), (dict(E1, owner=""), "no owner")]:
    chk(len(policy(doc([e2])).entries) == 0, "entry refused: " + why)
clock = [now]; q = A.Policy(x.path, tp, None, clock=lambda: clock[0]); q.reload()
chk(q.entry_for("acme", "srv1") is not None, "active")
clock[0] = now + 86400 * 11
chk(q.entry_for("acme", "srv1") is None, "expires by itself")
os.remove(x.path); x2 = A.Policy(x.path, tp); x2.entries = [dict(E1, _a=0, _b=1e12)]; x2.reload()
chk(x2.entries == [], "deleting the file ends autonomy")
env = {"GCRF_AUTONOMY": "on", "GCRF_AUTONOMY_KILL": os.path.join(d, "kill")}
chk(A.enabled(env) and not A.enabled({}) and not A.enabled({"GCRF_AUTONOMY": "yes"}), "off unless exactly 'on'")
open(env["GCRF_AUTONOMY_KILL"], "w").close()
chk(not A.enabled(env), "kill switch file turns it off at once")
# cycle with fakes
class Cur:
    def __init__(s, rows): s.rows = rows
    def fetchall(s): return s.rows
    def fetchone(s): return s.rows[0]
class Conn:
    def __init__(s, db): s.db = db
    def __enter__(s): return s
    def __exit__(s, *a): return False
    def execute(s, q, args=()):
        return Cur(s.db["pending"] if "status = 'pending'" in q else [{"n": s.db["used"]}])
class Desk:
    def __init__(s): s.calls = []
    def approve(s, pid, who, note): s.calls.append((pid, who))
os.environ.update(GCRF_AUTONOMY="on", GCRF_AUTONOMY_KILL=os.path.join(d, "nokill"))
db = {"pending": [{"proposal_id": "p1", "tenant_id": "acme", "endpoint_id": "srv1", **P},
                  {"proposal_id": "p2", "tenant_id": "acme", "endpoint_id": "srv2", **P}], "used": 0}
dk = Desk(); n = A.cycle(policy(doc([E1])), dk, lambda: Conn(db))
chk(n == 1 and dk.calls == [("p1", "gcrf-autonomy")], "cycle approves only the endpoint named in the policy, as gcrf-autonomy")
db["used"] = 1; dk = Desk()
chk(A.cycle(policy(doc([E1])), dk, lambda: Conn(db)) == 0 and not dk.calls, "cycle respects the hourly limit")
open(os.path.join(d, "nokill"), "w").close(); dk = Desk(); db["used"] = 0
chk(A.cycle(policy(doc([E1])), dk, lambda: Conn(db)) == 0 and not dk.calls, "cycle does nothing with the kill switch on")
print("FAILED %d" % fails if fails else "ALL PASSED"); sys.exit(1 if fails else 0)
