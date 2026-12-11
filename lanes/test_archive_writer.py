"""Run: python3 lanes/test_archive_writer.py"""
import json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pyarrow.parquet as pq
import archive_writer as aw
ok = 0
def check(c, m):
    global ok
    assert c, "FAIL: " + m
    ok += 1
class Err:
    def __init__(s, code): s._c = code
    def code(s): return s._c
class Msg:
    def __init__(s, v=None, err=None): s._v, s._e = v, err
    def value(s): return s._v
    def error(s): return s._e
class Cons:
    def __init__(s, batches): s.batches, s.commits = list(batches), 0
    def consume(s, num_messages, timeout): return s.batches.pop(0) if s.batches else []
    def commit(s, asynchronous=False): s.commits += 1
class Sink:
    def __init__(s, boom=False): s.calls, s.boom = [], boom
    def ship_written(s, root, path, events):
        s.calls.append((root, path, len(events)))
        if s.boom: raise RuntimeError("ch down")
def alert(i, **kw):
    d = {"alert_id": "a%d" % i, "ts": 1000 + i, "pid": 5, "ppid": 1, "uid": 1000, "gid": 1000, "comm": "detection:R014",
         "type": "detection", "score": 100, "alert": True, "reasons": ["R014", "t", "confidence:85"],
         "file": "sh opened /tmp/x.sh", "daddr": None, "dport": None, "machine_id": "vm-test", "customer_id": "cust-1"}
    d.update(kw); return d
def m(a): return Msg(json.dumps(a).encode())
NOW = 1795493717.5
root = tempfile.mkdtemp()
sink = Sink()
c = Cons([[m(alert(1)), m(alert(2)), m(alert(1)), Msg(b"not json"), Msg(b"[1]"), Msg(None, Err(-191))]])
w = aw.ArchiveWriter(c, root, sink, "fallback", clock=lambda: NOW)
n = w.step()
check(n == 2, "rows written %r" % n)
check(w.stats["duplicates"] == 1 and w.stats["malformed"] == 2, "dup/malformed counted %r" % w.stats)
check(c.commits == 1, "committed once after the write")
check(len(sink.calls) == 1 and sink.calls[0][2] == 2, "shipped once with 2 rows")
path = sink.calls[0][1]
rel = os.path.relpath(path, root)
check(rel.startswith("alerts/2026/11/24/04/") and rel.endswith(".parquet"), "layout " + rel)
t = pq.read_table(path).to_pydict()
check(t["comm"] == ["detection:R014"] * 2 and t["type"] == ["detection"] * 2, "comm/type")
check(t["alert"] == [True, True] and t["score"] == [100, 100], "alert/score")
check(json.loads(t["reasons"][0]) == ["R014", "t", "confidence:85"], "reasons json")
check(t["file"][0] == "sh opened /tmp/x.sh", "file")
check(t["received_at"] == [1795493717] * 2, "received_at")
check(t["id"][1] > t["id"][0] > 0 and len(set(t["id"])) == 2, "ids unique increasing")
check(not os.path.exists(path + ".tmp"), "no tmp file left")
# identity: host default + fallback tenant are passed to the sink as event fields
seen = {}
class Sink2(Sink):
    def ship_written(s, root, path, events): seen["e"] = events
w2 = aw.ArchiveWriter(Cons([[m(alert(3, customer_id="", machine_id=""))]]), root, Sink2(), "fallback", clock=lambda: NOW)
w2.step()
e = seen["e"][0]
check(e["customer_id"] == "fallback" and e["host"] == "linux" and e["agent"] == "" and e["machine_id"] == "", "extras " + repr(e))
check("alert_id" not in e, "alert_id not stored")
# redelivery of an already written alert id is dropped; a NEW id is kept
c3 = Cons([[m(alert(1)), m(alert(9))]])
w.consumer = c3
check(w.step() == 1 and w.stats["duplicates"] == 2, "redelivery dropped, new kept")
# sink failure never blocks the commit and is counted
w4 = aw.ArchiveWriter(Cons([[m(alert(5))]]), root, Sink(boom=True), "f", clock=lambda: NOW)
check(w4.step() == 1 and w4.consumer.commits == 1 and w4.stats["ship_errors"] == 1, "sink failure contained")
# parquet failure: nothing committed, id NOT remembered, redelivery works
bad = os.path.join(root, "blocker"); open(bad, "w").write("x")
c5 = Cons([[m(alert(7))]]); w5 = aw.ArchiveWriter(c5, bad, Sink(), "f", clock=lambda: NOW)
try:
    w5.step(); raised = False
except Exception:
    raised = True
check(raised and c5.commits == 0 and "a7" not in w5._seen, "write failure: no commit, id not remembered")
w5.root = root; w5.consumer = Cons([[m(alert(7))]])
check(w5.step() == 1, "same alert accepted after the failed attempt")
# only errors/malformed: commit advances, nothing written
c6 = Cons([[Msg(b"junk")]]); w6 = aw.ArchiveWriter(c6, root, Sink(), "f", clock=lambda: NOW)
check(w6.step() == 0 and c6.commits == 1, "malformed-only batch advances the offset")
c7 = Cons([[Msg(None, Err(-191))]]); w7 = aw.ArchiveWriter(c7, root, Sink(), "f", clock=lambda: NOW)
check(w7.step() == 0 and c7.commits == 0, "EOF-only batch does not commit")
check(aw.ArchiveWriter(Cons([]), root, Sink(), "f").step() == 0, "empty poll")
# seen cap
w8 = aw.ArchiveWriter(Cons([[m(alert(i)) for i in range(100, 110)]]), root, Sink(), "f", clock=lambda: NOW, seen_cap=4)
w8.step(); check(len(w8._seen) == 4, "seen set bounded")
# junk numeric fields do not lose the batch
w9 = aw.ArchiveWriter(Cons([[m(alert(20, pid="x", dport="y", score=None))]]), root, Sink(), "f", clock=lambda: NOW)
check(w9.step() == 1, "junk numeric fields tolerated")
check(aw.retention_settings({}) == (90, 365, 3600), "retention defaults match the old pipeline thread")
check(aw.retention_settings({"GHOST_RETENTION_RAW_DAYS": "30", "GHOST_RETENTION_ALERT_DAYS": "400", "GHOST_RETENTION_EVERY_S": "600"}) == (30, 400, 600), "retention env read")
check(aw.retention_settings({"GHOST_RETENTION_RAW_DAYS": "x"}) is None, "non-numeric refused")
check(aw.retention_settings({"GHOST_RETENTION_RAW_DAYS": "0"}) is None, "0 days refused (would delete everything)")
check(aw.retention_settings({"GHOST_RETENTION_EVERY_S": "5"}) is None, "interval under 60 s refused")
print("ALL %d CHECKS OK" % ok)
