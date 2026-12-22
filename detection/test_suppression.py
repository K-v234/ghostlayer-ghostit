import json, os, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import suppression as S
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

fails = 0
def chk(c, m):
    global fails
    print(("ok   " if c else "FAIL ") + m)
    fails += 0 if c else 1

d = tempfile.mkdtemp()
keys, trust = {}, {}
for n in ("alice", "bob", "carol"):
    k = Ed25519PrivateKey.generate(); keys[n] = k
    trust[n] = {"ed25519": k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()}
tp = os.path.join(d, "trust.json"); json.dump(trust, open(tp, "w"))
now = time.time()
def ts(t): return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
E1 = {"id": "s1", "tenant": "acme", "rule": "C10_IDENTITY", "owner": "ops", "reason": "backup agent logs in nightly",
      "created": ts(now - 60), "expires": ts(now + 86400 * 30), "file_contains": "backup-svc"}
def doc(entries, serial=1, signers=("alice", "bob")):
    pol = {"version": 1, "serial": serial, "entries": entries}
    data = S.PREFIX + S.canonical(pol).encode()
    return {"policy": pol, "approvals": [{"signer": s, "sig": keys[s].sign(data).hex()} for s in signers]}
def pol(document, state=None):
    p = os.path.join(d, "p%d.json" % int(time.time() * 1e6)); json.dump(document, open(p, "w"))
    sp = SuppressionPolicy = S.SuppressionPolicy(p, tp, state or os.path.join(d, "st%d" % int(time.time() * 1e6)))
    sp.reload(); return sp
A = {"comm": "detection:C10_IDENTITY", "customer_id": "acme", "machine_id": "m1", "file": "login by backup-svc"}

p = pol(doc([E1]))
r = p.apply(A)
chk(r.get("suppressed") is True and r["suppressed_by"] == "s1" and r["file"] == A["file"], "matching alert is marked, not changed or dropped")
chk(not p.apply(dict(A, customer_id="other")).get("suppressed"), "other tenant not suppressed")
chk(not p.apply(dict(A, file="login by root")).get("suppressed"), "narrowing field must match")
chk(not p.apply(dict(A, comm="detection:C10_OTHER")).get("suppressed"), "other rule not suppressed")
chk(len(pol(doc([E1], signers=("alice",))).entries) == 0, "one approver is not enough")
chk(len(pol(doc([E1], signers=("alice", "alice"))).entries) == 0, "same approver twice is one approver")
bad = doc([E1]); bad["policy"]["entries"][0]["reason"] = "changed after signing"
chk(len(pol(bad).entries) == 0, "tampered policy refused")
d3 = doc([E1], signers=("alice", "carol")); trust2 = dict(trust); trust2["carol"] = {"ed25519": trust["carol"]["ed25519"], "revoked": "true"}
chk(S.verify_document(d3, trust2)[0] is None, "revoked approver does not count")
for bad_e, why in [(dict(E1, tenant="*"), "wildcard tenant"), (dict(E1, rule="C15_EVT_RANSOMWARE"), "ransomware"),
                   (dict(E1, rule="CANARY_HIT"), "canary"), (dict(E1, expires=ts(now + 86400 * 200)), "too long"),
                   (dict(E1, expires=ts(now - 10)), "expired"), (dict(E1, owner=""), "no owner"),
                   (dict(E1, file_contains="*"), "wildcard narrowing"), (dict(E1, extra=1), "unknown field")]:
    q = pol(doc([bad_e]))
    chk(not q.apply(A).get("suppressed") and not q.apply(dict(A, comm="detection:" + bad_e["rule"])).get("suppressed"), "entry refused: " + why)
chk(S.never_suppressible("C20_EXFILTRATION") and S.never_suppressible("TELEMETRY_SHED"), "protected rule families")
sf = os.path.join(d, "floor")
p1 = pol(doc([E1], serial=5), sf)
p2 = pol(doc([E1], serial=4), sf)
chk(p1.serial == 5 and p2.serial == 0 and not p2.entries, "older serial refused after a newer one was accepted")
clock = [now]; q = S.SuppressionPolicy(p1.path, tp, os.path.join(d, "x"), clock=lambda: clock[0]); q.reload()
chk(q.apply(A).get("suppressed"), "active before expiry")
clock[0] = now + 86400 * 31
chk(not q.apply(A).get("suppressed"), "stops by itself at expiry")
# broken edit keeps the previous policy
q2 = S.SuppressionPolicy(p1.path, tp, os.path.join(d, "y")); q2.reload()
open(p1.path, "w").write("{not json"); q2.reload()
chk(q2.apply(A).get("suppressed"), "unreadable edit keeps previous policy")
# publisher integration never drops
import alert_publisher as ap
class Prod:
    def __init__(s): s.sent = []
    def produce(s, t, value=None, key=None, on_delivery=None): s.sent.append(json.loads(value))
    def poll(s, *a): return 0
    def flush(s, *a): return 0
pr = Prod(); pub = ap.AlertPublisher(lambda: pr, "alerts", os.path.join(d, "spool"))
pub.set_suppression(pol(doc([E1])))
pub.publish(A); pub.publish(dict(A, file="x"))
chk(len(pr.sent) == 2 and pr.sent[0].get("suppressed") is True and "suppressed" not in pr.sent[1], "publisher marks and still publishes both")
# bridge skips marked alerts
import incident_bridge as ib
b = ib.IncidentBridge(lambda: None, lambda: (lambda f: "iid"), clock=time.time)
chk(b.handle(json.dumps(dict(A, suppressed=True))) is None and b.stats.get("policy_suppressed") == 1, "bridge opens no incident for a marked alert")
# CLI round trip
kp = os.path.join(d, "k_dan"); tp2 = os.path.join(d, "t2.json")
S.main(["keygen", kp, "dan", tp2]); S.main(["keygen", os.path.join(d, "k_eve"), "eve", tp2])
pf = os.path.join(d, "cli.json"); json.dump({"policy": {"version": 1, "serial": 1, "entries": [E1]}}, open(pf, "w"))
S.main(["sign", pf, kp, "dan"]); S.main(["sign", pf, os.path.join(d, "k_eve"), "eve"])
chk(S.verify_document(json.load(open(pf)), json.load(open(tp2)))[0] is not None and oct(os.stat(kp).st_mode & 0o777) == "0o600", "cli keygen/sign/verify works, key file is 0600")
print("FAILED %d" % fails if fails else "ALL PASSED"); sys.exit(1 if fails else 0)
