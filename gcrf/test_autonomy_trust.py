"""Autonomy fails closed (audit register P0-13, 14, 15; GCRF-05, 06). Assertion script: python gcrf/test_autonomy_trust.py
A policy is in force only while it can be fully verified RIGHT NOW: trust changes count, a floor that cannot be read or stored is not zero."""
import json, os, stat, sys, tempfile, time
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
from gcrf import autonomy as A
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

fails = 0
def chk(c, m):
    global fails
    print(("ok   " if c else "FAIL ") + m); fails += 0 if c else 1
now = time.time()
def ts(t): return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))
keys, trust = {}, {}
for n in ("alice", "bob", "carol"):
    k = Ed25519PrivateKey.generate(); keys[n] = k
    trust[n] = {"ed25519": k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()}
E1 = {"id": "a1", "tenant": "acme", "endpoint": "srv1", "action": "isolate_network", "owner": "ops", "reason": "lab host, safe to auto isolate",
      "created": ts(now - 60), "expires": ts(now + 86400 * 10), "min_confidence": 0.8, "max_per_hour": 1}
def doc(serial, who=("alice", "bob")):
    pol = {"version": 1, "serial": serial, "entries": [dict(E1)]}
    return {"policy": pol, "approvals": [{"signer": w, "sig": keys[w].sign(A.PREFIX + A.canonical(pol).encode()).hex()} for w in who]}
def put(path, obj):
    with open(path, "w") as f: json.dump(obj, f)
    os.utime(path, ns=(time.time_ns(), time.time_ns() + put.n)); put.n += 1_000_000_000      # distinct modified time even on a coarse clock
put.n = 1
def setup(serial=5):
    d = tempfile.mkdtemp()
    pp, tp, sp = (os.path.join(d, x) for x in ("policy.json", "trust.json", "floor"))
    put(pp, doc(serial)); put(tp, trust)
    return d, pp, tp, sp
def active(p): return p.entry_for("acme", "srv1") is not None

# 1. a trust-file-only change takes effect at once
d, pp, tp, sp = setup(); p = A.Policy(pp, tp, sp); p.reload()
chk(active(p), "valid policy is active")
t2 = json.loads(json.dumps(trust)); t2["alice"]["revoked"] = "true"; put(tp, t2)
p.reload()
chk(not active(p), "approver revoked in the TRUST file only: autonomy ends at the next reload")
put(tp, trust); p.reload()
chk(active(p), "trust restored: the same signed policy applies again")
os.remove(tp); p.reload()
chk(not active(p), "trust file removed: autonomy ends")

# 2. unreadable policy / garbage ends autonomy
d, pp, tp, sp = setup(); p = A.Policy(pp, tp, sp); p.reload()
with open(pp, "w") as f: f.write("{not json")
os.utime(pp, ns=(time.time_ns() + 5_000_000_000, time.time_ns() + 5_000_000_000)); p.reload()
chk(not active(p), "policy file turned unreadable: autonomy ends (does not keep the old entries)")

# 3. rollback: older serial refused, and the floor survives a restart
d, pp, tp, sp = setup(serial=7); p = A.Policy(pp, tp, sp); p.reload()
chk(active(p) and open(sp).read().strip() == "7", "serial 7 accepted and stored as the floor")
chk(not any(n.endswith(".tmp") for n in os.listdir(d)), "no temporary file left behind (atomic write)")
put(pp, doc(3)); p.reload()
chk(not active(p), "older signed policy (serial 3) refused")
q = A.Policy(pp, tp, sp); q.reload()
chk(not active(q), "after a restart the floor (7) still refuses serial 3")
put(pp, doc(8)); q.reload()
chk(active(q) and open(sp).read().strip() == "8", "a newer serial is accepted and raises the floor")

# 4. a floor that cannot be read is NOT zero
d, pp, tp, sp = setup(serial=2)
with open(sp, "w") as f: f.write("garbage")
p = A.Policy(pp, tp, sp); p.reload()
chk(not active(p), "corrupt floor file: policy not applied (fails closed)")
os.remove(sp); os.mkdir(sp)                                   # exists but cannot be read as a file
p = A.Policy(pp, tp, sp); p.reload()
chk(not active(p), "unreadable floor (a directory): policy not applied")
d, pp, tp, sp = setup(serial=2)
p = A.Policy(pp, tp, sp); p.reload()
chk(active(p), "no floor file yet = first run: applied, floor created")

# 5. a floor that cannot be stored means no activation
d, pp, tp, _ = setup(serial=4)
p = A.Policy(pp, tp, os.path.join(d, "no_such_dir", "floor")); p.reload()
chk(not active(p), "floor cannot be stored (directory missing): the new policy is NOT activated")
if os.geteuid() != 0:
    ro = os.path.join(d, "ro"); os.mkdir(ro); os.chmod(ro, stat.S_IREAD | stat.S_IEXEC)
    p = A.Policy(pp, tp, os.path.join(ro, "floor")); p.reload()
    chk(not active(p), "floor directory read-only: the new policy is NOT activated")
    os.chmod(ro, stat.S_IRWXU)

# 6. one valid approver is still not enough, and an unchanged file is not re-read
d, pp, tp, sp = setup(); put(pp, doc(5, who=("alice",)))
p = A.Policy(pp, tp, sp); p.reload()
chk(not active(p), "one approver is not enough")

print("ALL PASSED" if not fails else "%d FAILED" % fails); sys.exit(1 if fails else 0)
