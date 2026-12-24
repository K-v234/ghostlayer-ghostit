import json, os, sys, tempfile, importlib.util
here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("ap", sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "alert_publisher.py"))
ap = importlib.util.module_from_spec(spec); spec.loader.exec_module(ap)
ok = 0
def chk(c, m):
    global ok
    if not c: print("FAIL:", m); sys.exit(1)
    ok += 1
class Prod:
    def __init__(s, fail=False, ack=False): s.msgs = []; s.fail = fail; s.polled = 0; s.ack = ack
    def produce(s, topic, value=None, key=None, on_delivery=None):
        if s.fail: raise RuntimeError("broker down")
        s.msgs.append((topic, key, value, on_delivery))
    def poll(s, t): s.polled += 1
    def flush(s, t):
        if s.ack:
            for m in s.msgs:
                if m[3]: m[3](None, None)
class Clock:
    t = 0.0
    def __call__(s): return s.t
tmp = tempfile.mkdtemp(); sp = os.path.join(tmp, "spool.jsonl")
A = {"comm": "detection:R005", "customer_id": "t1", "machine_id": "m1", "pid": 5, "source_ts": 9, "file": "x"}
# 1 publish -> topic with tenant key and an id
p = Prod(); pub = ap.AlertPublisher(lambda: p, "alerts", sp, clock=Clock())
pub.publish(A)
topic, key, val, cb = p.msgs[0]
chk(topic == "alerts" and key == b"t1", "topic+key")
chk(json.loads(val)["alert_id"] and json.loads(val)["comm"] == "detection:R005", "payload+id")
chk(pub.stats["published"] == 1 and not os.path.exists(sp), "no spool on success")
cb(None, None); chk(pub.stats["delivered"] == 1, "delivered counted")
chk(ap.alert_id(A) == ap.alert_id(dict(A)) and ap.alert_id(A) != ap.alert_id(dict(A, pid=6)), "id stable and specific")
# 2 produce failure -> spooled, not lost
pf = Prod(fail=True); c = Clock(); pub = ap.AlertPublisher(lambda: pf, "alerts", sp, clock=c)
pub.publish(A); pub.publish(dict(A, pid=7))
chk(pub.stats["spooled"] == 2 and len(open(sp).read().splitlines()) == 2, "spooled on produce failure")
# 3 delivery error -> spooled
os.remove(sp); p = Prod(); pub = ap.AlertPublisher(lambda: p, "alerts", sp, clock=Clock())
pub.publish(A); p.msgs[0][3]("boom", None)
chk(pub.stats["delivery_errors"] == 1 and pub.stats["spooled"] == 1, "spooled on delivery error")
# 4 service retries spool when the broker is back, and empties it
good = Prod(ack=True); c = Clock(); pub2 = ap.AlertPublisher(lambda: good, "alerts", sp, clock=c)
pub2.service()
chk(len(good.msgs) == 1 and not os.path.exists(sp) and not os.path.exists(sp + ".retry"), "retry drained spool")
chk(pub2.stats["retried"] == 1 and good.polled >= 0, "retry counted")
# 4b broker accepts but never confirms: the alert must stay on disk (it was deleted before confirmation)
with open(sp, "w") as f: f.write(json.dumps({"k": "t1", "v": json.dumps(A)}) + "\n")
silent = Prod(); pubs = ap.AlertPublisher(lambda: silent, "alerts", sp, clock=Clock()); pubs.service()
chk(len(silent.msgs) == 1 and len(open(sp).read().splitlines()) == 1 and not os.path.exists(sp + ".retry"), "unconfirmed alert returned to the spool")
# 4c delivery error during retry: still on disk exactly once
with open(sp, "w") as f: f.write(json.dumps({"k": "t1", "v": json.dumps(A)}) + "\n")
class ErrProd(Prod):
    def flush(s, t):
        for m in s.msgs: m[3]("boom", None)
ep = ErrProd(); pube = ap.AlertPublisher(lambda: ep, "alerts", sp, clock=Clock()); pube.service()
chk(len(open(sp).read().splitlines()) == 1 and not os.path.exists(sp + ".retry"), "failed retry returned to the spool once")
# 5 retry while broker still down re-spools (nothing lost)
with open(sp, "w") as f: f.write(json.dumps({"k": "t1", "v": json.dumps(A)}) + "\n")
bad = Prod(fail=True); pub3 = ap.AlertPublisher(lambda: bad, "alerts", sp, clock=Clock()); pub3.service()
chk(len(open(sp).read().splitlines()) == 1, "still spooled when broker down")
# 6 retry rate limit
good = Prod(); c = Clock(); pub4 = ap.AlertPublisher(lambda: good, "alerts", sp, clock=c, retry_every_s=5)
pub4.service(); n = len(good.msgs)
with open(sp, "w") as f: f.write(json.dumps({"k": "t1", "v": json.dumps(A)}) + "\n")
c.t = 1.0; pub4.service(); chk(len(good.msgs) == n, "rate limited")
c.t = 6.0; pub4.service(); chk(len(good.msgs) == n + 1, "retries after interval")
# 7 spool cap: explicit, counted loss
os.remove(sp) if os.path.exists(sp) else None
pc = Prod(fail=True); pub5 = ap.AlertPublisher(lambda: pc, "alerts", sp, spool_cap_bytes=200, clock=Clock())
for i in range(10): pub5.publish(dict(A, pid=i))
chk(pub5.stats["spool_dropped"] > 0 and pub5.stats["spooled"] >= 1 and pub5.stats["spooled"] + pub5.stats["spool_dropped"] == 10, "cap counted")
# 8 leftover .retry file from a crash is still processed
if os.path.exists(sp): os.remove(sp)
with open(sp + ".retry", "w") as f: f.write(json.dumps({"k": "t1", "v": json.dumps(A)}) + "\n")
good = Prod(); pub6 = ap.AlertPublisher(lambda: good, "alerts", sp, clock=Clock()); pub6.service()
chk(len(good.msgs) == 1 and not os.path.exists(sp + ".retry"), "leftover retry processed")
# 9 corrupt line does not stop the rest
with open(sp, "w") as f: f.write("garbage\n" + json.dumps({"k": "t1", "v": json.dumps(A)}) + "\n")
good = Prod(); pub7 = ap.AlertPublisher(lambda: good, "alerts", sp, clock=Clock()); pub7.service()
chk(len(good.msgs) == 1, "corrupt line skipped")
# 10 service never raises
class Boom(Prod):
    def poll(s, t): raise RuntimeError("x")
pb = Boom(); pub8 = ap.AlertPublisher(lambda: pb, "alerts", sp, clock=Clock()); pub8.publish(A); pub8.service()
chk(True, "service swallows errors")
# 11 the real producer is built with durable settings
import types
seen = {}
class P:
    def __init__(s, conf): seen.update(conf)
sys.modules["confluent_kafka"] = types.SimpleNamespace(Producer=P)
os.environ["GHOST_BROKERS"] = "b:1"
fp = ap.AlertPublisher.from_env(); fp._factory()
chk(seen["acks"] == "all" and seen["enable.idempotence"] is True and seen["bootstrap.servers"] == "b:1", "durable producer config")
chk(fp._topic == "ghost.alerts.v1", "default topic")
print("OK", ok)
