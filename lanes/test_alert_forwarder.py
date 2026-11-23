import json, os, sys, importlib.util
here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("af", sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "alert_forwarder.py"))
af = importlib.util.module_from_spec(spec); spec.loader.exec_module(af)
ok = 0
def chk(c, m):
    global ok
    if not c: print("FAIL:", m); sys.exit(1)
    ok += 1
class Err:
    def __init__(s, c): s.c = c
    def code(s): return s.c
class Msg:
    def __init__(s, v, err=None): s.v = v; s.e = err
    def value(s): return s.v
    def error(s): return s.e
class Cons:
    def __init__(s, batches): s.b = list(batches); s.commits = 0
    def consume(s, n, t): return s.b.pop(0) if s.b else []
    def commit(s, asynchronous=False): s.commits += 1
class Fwd:
    def __init__(s, keys, fail=False): s.keys = keys; s.sent = []; s.fail = fail
    def send(s, tenant, events):
        if s.fail: raise OSError("pipeline down")
        if tenant not in s.keys: return False
        s.sent.append((tenant, events)); return True
M = lambda **k: Msg(json.dumps(dict({"comm": "detection:R005", "alert_id": "a1"}, **k)).encode())
# 1 grouped by tenant, alert_id stripped, committed on the next step only
c = Cons([[M(customer_id="t1"), M(customer_id="t2"), M(customer_id="t1")]]); f = Fwd({"t1", "t2", "fb"})
fw = af.AlertForwarder(c, f, "fb")
chk(fw.step() == 3, "three forwarded")
chk(sorted((t, len(e)) for t, e in f.sent) == [("t1", 2), ("t2", 1)], "grouped by tenant")
chk(all("alert_id" not in a for _, e in f.sent for a in e), "alert_id stripped")
chk(c.commits == 0, "not committed before the next step")
fw.step(); chk(c.commits == 1, "committed on next step")
fw.step(); chk(c.commits == 1, "no commit when nothing pending")
# 2 missing tenant -> fallback
c = Cons([[M(), M(customer_id="unknown")]]); f = Fwd({"fb"}); fw = af.AlertForwarder(c, f, "fb"); fw.step()
chk(sum(len(e) for t, e in f.sent if t == "fb") == 2, "fallback used")
chk(fw.stats["fallback_tenant"] == 1 and fw.stats["forwarded"] == 2, "fallback counted")
# 3 no key anywhere -> counted, not forwarded, not crashed
c = Cons([[M(customer_id="x")]]); f = Fwd(set()); fw = af.AlertForwarder(c, f, "fb"); fw.step()
chk(fw.stats["no_key"] == 1 and fw.stats["forwarded"] == 0, "no key counted")
# 4 forward failure raises and never commits
c = Cons([[M(customer_id="t1")]]); f = Fwd({"t1"}, fail=True); fw = af.AlertForwarder(c, f, "fb")
try: fw.step(); chk(False, "should raise")
except OSError: chk(True, "raises")
chk(c.commits == 0, "no commit after failure")
# 5 malformed skipped, EOF ignored, other errors skipped
c = Cons([[Msg(b"not json"), Msg(None, Err(af.PARTITION_EOF)), Msg(None, Err(1)), M(customer_id="t1")]]); f = Fwd({"t1"})
fw = af.AlertForwarder(c, f, "fb"); chk(fw.step() == 1 and fw.stats["malformed"] == 1, "malformed and errors skipped")
print("OK", ok)
