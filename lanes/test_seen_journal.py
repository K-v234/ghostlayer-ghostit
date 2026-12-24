"""Run: python3 lanes/test_seen_journal.py  (REL-09: archive duplicate memory survives a restart)"""
import json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import archive_writer as aw
import raw_archive_writer as raw
from seen_journal import SeenJournal
from test_archive_writer import Cons, Msg, Sink, alert  # noqa
ok = 0
def check(c, m):
    global ok
    assert c, "FAIL: " + m
    ok += 1

d = tempfile.mkdtemp()
j = os.path.join(d, ".seen")
# journal basics: cap, torn line, compaction
sj = SeenJournal(j, 5)
sj.append(["a", "b", "c"])
with open(j, "a") as f: f.write("tor")          # crash mid-append
check(SeenJournal(j, 5).load() == ["a", "b", "c"], "torn last line ignored")
sj2 = SeenJournal(j, 5); sj2.load()
for i in range(40): sj2.append(["x%d" % i])
check(len(open(j).read().split()) <= 16, "journal compacted")
check(SeenJournal(j, 5).load()[-1] == "x39" and len(SeenJournal(j, 5).load()) == 5, "newest ids kept")

# alert writer: a redelivered alert after restart is not written twice
root = os.path.join(d, "arch"); os.makedirs(root)
jf = os.path.join(root, ".seen_alerts")
def run(msgs):
    w = aw.ArchiveWriter(Cons([msgs]), root, Sink(), "fb", journal=jf)
    return w, w.step()
w1, n1 = run([Msg(json.dumps(alert(1)).encode()), Msg(json.dumps(alert(2)).encode())])
check(n1 == 2, "first run writes both")
w2, n2 = run([Msg(json.dumps(alert(2)).encode()), Msg(json.dumps(alert(3)).encode())])   # restart + redelivery
check(n2 == 1 and w2.stats["duplicates"] == 1, "alert seen before restart is a duplicate")
w3 = aw.ArchiveWriter(Cons([[Msg(json.dumps(alert(2)).encode())]]), root, Sink(), "fb")  # without journal: old behaviour
check(w3.step() == 1, "no journal -> memory only (proves the journal is what dedups)")

# raw writer
class Ev:
    def __init__(s, i): s.event_id = i; s.tenant_id = "t"; s.boot_id = "b"; s.monotonic_sequence = 1; s.process = None
decode = lambda v: Ev(v.decode())
to_event = lambda ev: {"ts": 1, "type": "x", "score": 1}
rroot = os.path.join(d, "raw"); os.makedirs(rroot)
rj = os.path.join(rroot, ".seen_events")
def rrun(ids):
    w = raw.RawArchiveWriter(Cons([[Msg(i.encode()) for i in ids]]), rroot, Sink(), decode, to_event, max_events=1, journal=rj)
    return w, w.step()
r1, m1 = rrun(["e1"])
check(m1 == 1, "raw first write")
r2, m2 = rrun(["e1"])
check(m2 == 0 and r2.stats["duplicates"] == 1, "raw duplicate after restart")
print("seen journal tests passed:", ok)
