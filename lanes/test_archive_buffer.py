"""Run: python3 lanes/test_archive_buffer.py"""
import json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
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
    def __init__(s): s.calls = []
    def ship_written(s, root, path, events): s.calls.append((root, path, len(events)))
def alert(i):
    return {"alert_id": "a%d" % i, "ts": 1000 + i, "pid": 5, "ppid": 1, "uid": 1000, "gid": 1000, "comm": "detection:R014",
            "type": "detection", "score": 100, "alert": True, "reasons": ["R014"], "file": "x", "daddr": None, "dport": None,
            "machine_id": "vm-test", "customer_id": "cust-1"}
def m(a): return Msg(json.dumps(a).encode())
t = [1795493717.5]
clock = lambda: t[0]
root = tempfile.mkdtemp()

sink = Sink(); c = Cons([[m(alert(1)), m(alert(2))], [m(alert(3))], []])
w = aw.ArchiveWriter(c, root, sink, "fb", clock=clock, max_age=20)
check(w.step() == 0 and c.commits == 0 and not sink.calls, "held at t0")
t[0] += 5
check(w.step() == 0 and c.commits == 0 and not sink.calls, "still held at +5 s")
t[0] += 16
n = w.step()
check(n == 3 and len(sink.calls) == 1 and sink.calls[0][2] == 3 and c.commits == 1, "flushed once with 3 rows %r" % n)

sink = Sink(); c = Cons([[m(alert(11)), m(alert(12))]])
w = aw.ArchiveWriter(c, root, sink, "fb", clock=clock, max_batch=2, max_age=20)
check(w.step() == 2 and len(sink.calls) == 1, "a full batch flushes at once")

sink = Sink(); c = Cons([[m(alert(21))], [m(alert(21)), m(alert(22))], []])
w = aw.ArchiveWriter(c, root, sink, "fb", clock=clock, max_age=20)
w.step(); w.step(); t[0] += 21; n = w.step()
check(n == 2 and w.stats["duplicates"] == 1, "duplicate across held steps counted once %r %r" % (n, w.stats))

sink = Sink(); c = Cons([[m(alert(31))], []])
w = aw.ArchiveWriter(c, root, sink, "fb", clock=clock, max_age=20)
check(w.step() == 0, "held")
check(w.step(force=True) == 1 and c.commits == 1, "force flush writes and commits")

sink = Sink(); c = Cons([[m(alert(41))]])
w = aw.ArchiveWriter(c, root, sink, "fb", clock=clock)
check(w.step() == 1 and c.commits == 1, "default max_age 0 writes at once")

sink = Sink(); c = Cons([[m(alert(51)), m(alert(52))], []])
w = aw.ArchiveWriter(c, root, sink, "fb", clock=clock)
orig = aw.write_parquet
def boom(events, path): raise OSError("disk full")
aw.write_parquet = boom
try:
    w.step(); raised = False
except OSError:
    raised = True
aw.write_parquet = orig
check(raised and c.commits == 0, "a failed write raises and does not commit")
n = w.step()
check(n == 2 and c.commits == 1 and len(sink.calls) == 1, "the retry writes the held alerts %r" % n)
print("OK", ok)
