import glob, json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pyarrow.parquet as pq
import raw_archive_writer as RW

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
class Ev:
    def __init__(s, d): s.d = d; s.event_id = d["event_id"]; s.tenant_id = d.get("tenant", "t1"); s.endpoint_id = d.get("endpoint", "ep1"); s.attributes = d.get("attrs", {})
def decode(raw):
    try:
        return Ev(json.loads(raw))
    except Exception:
        return None
def to_event(ev):
    d = {k: v for k, v in ev.d.items() if k not in ("event_id", "tenant", "endpoint", "attrs")}
    d["_archived"] = True
    return d
class Consumer:
    def __init__(s, batches): s.b = list(batches); s.commits = 0
    def consume(s, num_messages, timeout): return s.b.pop(0) if s.b else []
    def commit(s, asynchronous=False): s.commits += 1
class Sink:
    def __init__(s): s.calls = []; s.fail = False
    def ship_written(s, root, path, events):
        if s.fail: raise RuntimeError("clickhouse down")
        s.calls.append((root, path, list(events)))
class Clock:
    def __init__(s, t=1795500000.0): s.t = t
    def __call__(s): return s.t
def m(i, **kw):
    d = {"event_id": "e%d" % i, "pid": 10 + i, "comm": "bash", "type": "open", "file": "/tmp/x%d" % i, "ts": 5, "machine_id": "vm-test"}
    d.update(kw); return Msg(json.dumps(d).encode())
def rows(root):
    out = []
    for f in sorted(glob.glob(root + "/**/*.parquet", recursive=True)):
        out += pq.read_table(f).to_pylist()
    return out

# ---- batch, layout, enrichment
r = tempfile.mkdtemp(); sink = Sink(); clk = Clock()
c = Consumer([[m(1), m(2, score=77), m(3, file="/etc/shadow"), m(4, file="/home/a/.ssh/id_rsa", tenant="t2")]])
w = RW.RawArchiveWriter(c, r, sink, decode, to_event, clock=clk, max_events=4)
check(w.step() == 4, "flushes when max_events reached")
files = glob.glob(r + "/**/*.parquet", recursive=True)
check(len(files) == 1 and "/alerts/" not in files[0] and "/2026/11/" in files[0], "one raw file in YYYY/MM/DD/HH, not under alerts: %s" % files)
R = rows(r)
check([x["id"] for x in R] == sorted(set(x["id"] for x in R)), "ids strictly increasing")
check(all(x["received_at"] == 1795500000 for x in R), "received_at = write time")
check(R[0]["score"] == 10 and R[1]["score"] == 77, "default score 10, sensor score kept")
check([x["dpdp_pii_flag"] for x in R] == [False, False, True, True], "pii flag by path")
check(all(x["comm"] == "bash" and x["type"] == "open" for x in R), "fields carried")
ev = sink.calls[0][2]
check([e["customer_id"] for e in ev] == ["t1", "t1", "t1", "t2"], "customer_id from the event tenant")
check(all(e["host"] == "linux" and e["machine_id"] == "vm-test" and "_archived" not in e for e in ev), "host/machine; internal tag stripped")
check(c.commits == 1, "committed once after the write")

# ---- thresholds
r = tempfile.mkdtemp(); sink = Sink(); clk = Clock(); c = Consumer([[m(1), m(2)], [], []])
w = RW.RawArchiveWriter(c, r, sink, decode, to_event, clock=clk, max_events=10, max_age=20)
check(w.step() == 0 and c.commits == 0 and not glob.glob(r + "/**/*.parquet", recursive=True), "below thresholds: nothing written or committed")
clk.t += 21
check(w.step() == 2 and c.commits == 1, "age threshold flushes and commits")

# ---- duplicates
r = tempfile.mkdtemp(); sink = Sink(); c = Consumer([[m(1), m(1), m(2)], [m(2), m(3)]])
w = RW.RawArchiveWriter(c, r, sink, decode, to_event, clock=Clock(), max_events=2)
w.step(); w.step(); w.close()
check(len(rows(r)) == 3 and w.stats["duplicates"] == 2, "duplicates dropped within and across batches %s" % w.stats)

# ---- malformed
r = tempfile.mkdtemp(); c = Consumer([[Msg(b"garbage"), Msg(None, Err(RW.PARTITION_EOF))]])
w = RW.RawArchiveWriter(c, r, Sink(), decode, to_event, clock=Clock())
w.step()
check(w.stats["malformed"] == 1 and c.commits == 1 and not rows(r), "malformed-only batch is committed, no file")
c = Consumer([[Msg(None, Err(RW.PARTITION_EOF))]]); w = RW.RawArchiveWriter(c, r, Sink(), decode, to_event, clock=Clock()); w.step()
check(c.commits == 0, "EOF alone does not commit")

# ---- write failure keeps the batch, no commit, no forgetting
r = tempfile.mkdtemp(); sink = Sink(); c = Consumer([[m(1), m(2)], []])
w = RW.RawArchiveWriter(c, r, sink, decode, to_event, clock=Clock(), max_events=2)
orig = RW.write_parquet
def boom(*a, **k): raise OSError("disk full")
RW.write_parquet = boom
try:
    w.step(); check(False, "write error must raise")
except OSError:
    pass
check(c.commits == 0 and w.stats["write_errors"] == 1, "no commit on write failure")
RW.write_parquet = orig
check(w.step() == 2 and c.commits == 1 and len(rows(r)) == 2, "retried batch written once")
w.step()
check(len(rows(r)) == 2, "no duplicate after retry")

# ---- sink failure contained
r = tempfile.mkdtemp(); sink = Sink(); sink.fail = True; c = Consumer([[m(1)]])
w = RW.RawArchiveWriter(c, r, sink, decode, to_event, clock=Clock(), max_events=1)
check(w.step() == 1 and w.stats["ship_errors"] == 1 and c.commits == 1 and len(rows(r)) == 1, "ship failure does not lose or block")

# ---- ids unique across files
r = tempfile.mkdtemp(); c = Consumer([[m(1)], [m(2)], [m(3)]]); clk = Clock()
w = RW.RawArchiveWriter(c, r, Sink(), decode, to_event, clock=clk, max_events=1)
w.step(); w.step(); w.step()
ids = [x["id"] for x in rows(r)]
check(len(set(ids)) == 3 and len(glob.glob(r + "/**/*.parquet", recursive=True)) == 3, "unique ids and file names even at the same clock tick")

# ---- close flushes pending
r = tempfile.mkdtemp(); c = Consumer([[m(1)]]); w = RW.RawArchiveWriter(c, r, Sink(), decode, to_event, clock=Clock(), max_events=100)
w.step(); w.close()
check(len(rows(r)) == 1 and c.commits == 1, "close writes and commits what is pending")

# ---- starting offsets
T = [("a", 0), ("a", 1), ("b", 2)]
o = RW.choose_offsets(T, {("a", 0): 50, ("a", 1): -1001}, {("a", 0): 10, ("a", 1): 7, ("b", 2): 99})
check(o == {("a", 0): 50, ("a", 1): 7, ("b", 2): 99}, "own offset wins, otherwise the storage lane's, %r" % o)
check(RW.choose_offsets([("a", 5)], {}, {}) == {("a", 5): None}, "neither known -> default reset")
check(RW.choose_offsets([("a", 0)], {("a", 0): 0}, {("a", 0): 9}) == {("a", 0): 0}, "own offset 0 is valid and is kept")
# ---- the agent build reaches ClickHouse with the batch (not a Parquet column): the stamped build wins over the collector's own name
r = tempfile.mkdtemp(); sink = Sink()
c = Consumer([[m(21, agent_build="linux-ebpf/0.3.1"), m(22, agent="windows-c9"), m(23, agent_build="windows-sidecar/0.1.0", agent="windows-c9"), m(24)]])
w = RW.RawArchiveWriter(c, r, sink, decode, to_event, clock=Clock(1795500200.0), max_events=4)
w.step(); w.close()
shipped = {e["pid"]: e["agent"] for e in sink.calls[0][2]}
check(shipped == {31: "linux-ebpf/0.3.1", 32: "windows-c9", 33: "windows-sidecar/0.1.0", 34: ""}, "agent goes to ClickHouse with the batch: %s" % shipped)
check(all("agent" not in x for x in rows(r)), "the parquet file has no agent column (mixed-schema reads fail in DuckDB)")
# ---- the real to_event keeps only a fixed key list (ghost_events.to_pipeline_event): the build must come from the event's attributes
KEEP = ("pid", "comm", "type", "file", "ts", "machine_id")
def to_event_real(ev): return {k: v for k, v in to_event(ev).items() if k in KEEP}
r = tempfile.mkdtemp(); sink = Sink()
c = Consumer([[m(41, attrs={"agent_build": "windows-sidecar/0.1.0+abc1234"}), m(42, attrs={"agent_build": "x" * 200}), m(43), m(44, agent="windows-c9")]])
w = RW.RawArchiveWriter(c, r, sink, decode, to_event_real, clock=Clock(1795500300.0), max_events=4)
w.step(); w.close()
got = {e["pid"]: e["agent"] for e in sink.calls[0][2]}
check(got == {51: "windows-sidecar/0.1.0+abc1234", 52: "x" * 64, 53: "", 54: ""}, "agent from event attributes despite the key filter (and cut at 64): %s" % got)
# ---- native payload store (flag-gated, separate tree)
import gzip
def native_rows(d):
    out = []
    for f in glob.glob(d + "/**/*.jsonl.gz", recursive=True):
        with gzip.open(f, "rt") as fh:
            out += [json.loads(x) for x in fh]
    return out
def mn(i, **attrs): return json.dumps({"event_id": "n%d" % i, "pid": 50 + i, "attrs": attrs}).encode()
# off by default: no tree is created, nothing changes
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native")
w = RW.RawArchiveWriter(Consumer([[Msg(mn(1, a="1"))]]), r, Sink(), decode, to_event, clock=Clock(), max_events=1)
w.step(); check(not os.path.exists(nd) and w.stats["native_rows"] == 0 and len(rows(r)) == 1, "native store is off unless a directory is given")
# on: records carry the key and the agent's own attributes; the archive is unchanged and the trees are disjoint
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native"); c = Consumer([[Msg(mn(1, start_time_ns="77", k="v")), Msg(mn(2, z="0"))]])
w = RW.RawArchiveWriter(c, r, Sink(), decode, to_event, clock=Clock(), max_events=2, native_dir=nd, native_min_free=0)
w.step()
nr = sorted(native_rows(nd), key=lambda x: x["event_id"])
check([x["event_id"] for x in nr] == ["n1", "n2"] and nr[0]["native"] == {"start_time_ns": "77", "k": "v"} and nr[0]["tenant_id"] == "t1" and nr[0]["endpoint_id"] == "ep1", "native payload and join key stored: %r" % nr)
check(len(rows(r)) == 2 and not glob.glob(r + "/**/*.jsonl.gz", recursive=True) and not glob.glob(nd + "/**/*.parquet", recursive=True), "archive unchanged; native files never under the archive root")
check(w.stats["native_rows"] == 2 and w.stats["native_files"] == 1 and not glob.glob(nd + "/**/.*.tmp", recursive=True), "counted, no temp file left")
# a native directory inside the archive root is refused
r = tempfile.mkdtemp(); w = RW.RawArchiveWriter(Consumer([[Msg(mn(1, a="1"))]]), r, Sink(), decode, to_event, clock=Clock(), max_events=1, native_dir=os.path.join(r, "native"))
w.step(); check(not os.path.exists(os.path.join(r, "native")) and len(rows(r)) == 1, "native dir inside the archive root is refused")
# low disk: skipped and counted, archive still written
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native")
w = RW.RawArchiveWriter(Consumer([[Msg(mn(1, a="1"))]]), r, Sink(), decode, to_event, clock=Clock(), max_events=1, native_dir=nd, native_min_free=1 << 60)
w.step(); check(w.stats["native_skipped_disk"] == 1 and not os.path.exists(nd) and len(rows(r)) == 1, "low disk skips the native store, not the archive")
# failure contained: the native path is a file, so it cannot be a directory
r = tempfile.mkdtemp(); bad = os.path.join(tempfile.mkdtemp(), "f"); open(bad, "w").close(); c = Consumer([[Msg(mn(1, a="1"))]])
w = RW.RawArchiveWriter(c, r, Sink(), decode, to_event, clock=Clock(), max_events=1, native_dir=os.path.join(bad, "x"), native_min_free=0)
check(w.step() == 1 and w.stats["native_errors"] == 1 and c.commits == 1 and len(rows(r)) == 1, "native failure never blocks the archive or the commit")
# oversize payload is marked truncated, never silently cut
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native")
w = RW.RawArchiveWriter(Consumer([[Msg(mn(1, big="x" * 70000))]]), r, Sink(), decode, to_event, clock=Clock(), max_events=1, native_dir=nd, native_min_free=0)
w.step(); x = native_rows(nd)[0]
check(x["truncated"] is True and x["native"] == {} and x["native_bytes"] > 65536 and w.stats["native_truncated"] == 1, "oversize native payload is flagged, not cut")
# a failed Parquet write writes no native file (the archive comes first)
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native"); orig = RW.write_parquet
w = RW.RawArchiveWriter(Consumer([[Msg(mn(1, a="1"))]]), r, Sink(), decode, to_event, clock=Clock(), max_events=1, native_dir=nd, native_min_free=0)
RW.write_parquet = boom
try:
    w.step()
except OSError:
    pass
RW.write_parquet = orig
check(not os.path.exists(nd), "no native file when the archive write failed")

print("ALL %d CHECKS OK" % ok)


# ---- WI-DL-01: the key is tenant/endpoint/event_id, not the bare id
r = tempfile.mkdtemp(); sink = Sink()
c = Consumer([[m(1, endpoint="winA"), m(1, endpoint="winB"), m(1, endpoint="winA"), m(1, endpoint="winA", tenant="t2")]])
w = RW.RawArchiveWriter(c, r, sink, decode, to_event, clock=Clock(), max_events=10)
w.step(); w.close()
check(len(rows(r)) == 3, "same id on two endpoints and on two tenants: all kept; the repeat on winA dropped (%d rows)" % len(rows(r)))
check(w.stats["duplicates"] == 1 and w.stats["duplicates_by_endpoint"] == {"t1/winA": 1}, "repeat counted per tenant/endpoint: %s" % w.stats)

# ---- a replay storm (the same line 100 times) leaves one row, counted, and survives a restart through the journal
r = tempfile.mkdtemp(); jf = os.path.join(r, ".seen"); sink = Sink()
c = Consumer([[m(7, endpoint="winA") for _ in range(100)]])
w = RW.RawArchiveWriter(c, r, sink, decode, to_event, clock=Clock(), max_events=1, journal=jf)
w.step(); w.close()
check(len(rows(r)) == 1 and w.stats["duplicates"] == 99, "100 copies: one stored, 99 counted (%s)" % w.stats)
c2 = Consumer([[m(7, endpoint="winA"), m(8, endpoint="winA")]])
w2 = RW.RawArchiveWriter(c2, r, Sink(), decode, to_event, clock=Clock(1795500100.0), max_events=10, journal=jf)   # restart (a later clock: the file name carries the time)
w2.step(); w2.close()
check(len(rows(r)) == 2 and w2.stats["duplicates"] == 1, "after a restart the journal still recognises the old event (%s)" % w2.stats)

# ---- the window is bounded: an id older than seen_cap events is forgotten (documented limit, sized by GHOST_ARCHIVE_SEEN_CAP)
r = tempfile.mkdtemp()
c = Consumer([[m(i) for i in range(10)], [m(0)]])
clk = Clock()
w = RW.RawArchiveWriter(c, r, Sink(), decode, to_event, clock=clk, max_events=10, seen_cap=5)
w.step(); clk.t += 100; w.step(); w.close()   # the file name carries the time: a fixed clock could overwrite the first file
check(len(rows(r)) == 11, "outside the window a repeat is stored again (this is the limit, not a guarantee)")
# ---- native payload store (flag-gated, separate tree)
import gzip
def native_rows(d):
    out = []
    for f in glob.glob(d + "/**/*.jsonl.gz", recursive=True):
        with gzip.open(f, "rt") as fh:
            out += [json.loads(x) for x in fh]
    return out
def mn(i, **attrs): return json.dumps({"event_id": "n%d" % i, "pid": 50 + i, "attrs": attrs}).encode()
# off by default: no tree is created, nothing changes
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native")
w = RW.RawArchiveWriter(Consumer([[Msg(mn(1, a="1"))]]), r, Sink(), decode, to_event, clock=Clock(), max_events=1)
w.step(); check(not os.path.exists(nd) and w.stats["native_rows"] == 0 and len(rows(r)) == 1, "native store is off unless a directory is given")
# on: records carry the key and the agent's own attributes; the archive is unchanged and the trees are disjoint
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native"); c = Consumer([[Msg(mn(1, start_time_ns="77", k="v")), Msg(mn(2, z="0"))]])
w = RW.RawArchiveWriter(c, r, Sink(), decode, to_event, clock=Clock(), max_events=2, native_dir=nd, native_min_free=0)
w.step()
nr = sorted(native_rows(nd), key=lambda x: x["event_id"])
check([x["event_id"] for x in nr] == ["n1", "n2"] and nr[0]["native"] == {"start_time_ns": "77", "k": "v"} and nr[0]["tenant_id"] == "t1" and nr[0]["endpoint_id"] == "ep1", "native payload and join key stored: %r" % nr)
check(len(rows(r)) == 2 and not glob.glob(r + "/**/*.jsonl.gz", recursive=True) and not glob.glob(nd + "/**/*.parquet", recursive=True), "archive unchanged; native files never under the archive root")
check(w.stats["native_rows"] == 2 and w.stats["native_files"] == 1 and not glob.glob(nd + "/**/.*.tmp", recursive=True), "counted, no temp file left")
# a native directory inside the archive root is refused
r = tempfile.mkdtemp(); w = RW.RawArchiveWriter(Consumer([[Msg(mn(1, a="1"))]]), r, Sink(), decode, to_event, clock=Clock(), max_events=1, native_dir=os.path.join(r, "native"))
w.step(); check(not os.path.exists(os.path.join(r, "native")) and len(rows(r)) == 1, "native dir inside the archive root is refused")
# low disk: skipped and counted, archive still written
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native")
w = RW.RawArchiveWriter(Consumer([[Msg(mn(1, a="1"))]]), r, Sink(), decode, to_event, clock=Clock(), max_events=1, native_dir=nd, native_min_free=1 << 60)
w.step(); check(w.stats["native_skipped_disk"] == 1 and not os.path.exists(nd) and len(rows(r)) == 1, "low disk skips the native store, not the archive")
# failure contained: the native path is a file, so it cannot be a directory
r = tempfile.mkdtemp(); bad = os.path.join(tempfile.mkdtemp(), "f"); open(bad, "w").close(); c = Consumer([[Msg(mn(1, a="1"))]])
w = RW.RawArchiveWriter(c, r, Sink(), decode, to_event, clock=Clock(), max_events=1, native_dir=os.path.join(bad, "x"), native_min_free=0)
check(w.step() == 1 and w.stats["native_errors"] == 1 and c.commits == 1 and len(rows(r)) == 1, "native failure never blocks the archive or the commit")
# oversize payload is marked truncated, never silently cut
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native")
w = RW.RawArchiveWriter(Consumer([[Msg(mn(1, big="x" * 70000))]]), r, Sink(), decode, to_event, clock=Clock(), max_events=1, native_dir=nd, native_min_free=0)
w.step(); x = native_rows(nd)[0]
check(x["truncated"] is True and x["native"] == {} and x["native_bytes"] > 65536 and w.stats["native_truncated"] == 1, "oversize native payload is flagged, not cut")
# a failed Parquet write writes no native file (the archive comes first)
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native"); orig = RW.write_parquet
w = RW.RawArchiveWriter(Consumer([[Msg(mn(1, a="1"))]]), r, Sink(), decode, to_event, clock=Clock(), max_events=1, native_dir=nd, native_min_free=0)
RW.write_parquet = boom
try:
    w.step()
except OSError:
    pass
RW.write_parquet = orig
check(not os.path.exists(nd), "no native file when the archive write failed")

# ---- native retention: old hour directories go, recent ones, foreign files and odd names stay; off by default
from datetime import datetime, timezone
def hour_dir(base, t):
    d = os.path.join(base, datetime.fromtimestamp(t, timezone.utc).strftime("%Y/%m/%d/%H")); os.makedirs(d, exist_ok=True); return d
NOW = 1795500000.0
def touch(d, name): p = os.path.join(d, name); open(p, "w").write("x"); return p
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native")
old = hour_dir(nd, NOW - 4 * 86400); edge = hour_dir(nd, NOW - 3 * 86400 + 60); recent = hour_dir(nd, NOW - 86400)
f_old, f_tmp, f_foreign = touch(old, "native_1_1_1.jsonl.gz"), touch(old, ".native_1_1_2.jsonl.gz.tmp"), touch(old, "keep_me.txt")
f_edge, f_recent = touch(edge, "native_2_2_2.jsonl.gz"), touch(recent, "native_3_3_3.jsonl.gz")
f_end = touch(hour_dir(nd, NOW - 3 * 86400 - 3600 + 60), "native_4_4_4.jsonl.gz")   # ended exactly at the cutoff: deleted
os.makedirs(os.path.join(nd, "notes")); f_note = touch(os.path.join(nd, "notes"), "native_9.jsonl.gz")
w = RW.RawArchiveWriter(Consumer([]), r, Sink(), decode, to_event, clock=Clock(), native_dir=nd, native_min_free=0, native_retention_days=3)
w._prune_native(NOW)
check(not os.path.exists(f_old) and not os.path.exists(f_tmp), "old native files deleted")
check(os.path.exists(f_foreign) and os.path.isdir(old), "a foreign file in an old hour is never deleted (and keeps its directory)")
check(os.path.exists(f_edge), "an hour that ended inside the retention is kept")
check(not os.path.exists(f_end), "an hour that ended exactly at the cutoff is deleted")
check(os.path.exists(f_recent), "a recent native file is kept")
check(os.path.exists(f_note), "a directory that is not a date is left alone")
check(w.stats["native_pruned_files"] == 3 and w.stats["native_prune_errors"] == 0, "prune counts")
# an empty old tree is removed, the native root itself never
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native"); old = hour_dir(nd, NOW - 9 * 86400); touch(old, "native_1_1_1.jsonl.gz")
w = RW.RawArchiveWriter(Consumer([]), r, Sink(), decode, to_event, clock=Clock(), native_dir=nd, native_min_free=0, native_retention_days=3)
w._prune_native(NOW)
check(os.path.isdir(nd) and os.listdir(nd) == [], "empty date directories removed, the native root stays")
# at most once an hour
old = hour_dir(nd, NOW - 9 * 86400); g = touch(old, "native_1_1_1.jsonl.gz")
w._prune_native(NOW + 60); check(os.path.exists(g), "second call inside an hour does nothing")
w._prune_native(NOW + 3601); check(not os.path.exists(g), "next hour prunes again")
# off unless asked: no days, 0 days, or a bad value delete nothing; the env parser
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native"); old = hour_dir(nd, NOW - 99 * 86400); g = touch(old, "native_1_1_1.jsonl.gz")
for days in (None, 0, -1):
    w = RW.RawArchiveWriter(Consumer([]), r, Sink(), decode, to_event, clock=Clock(), native_dir=nd, native_min_free=0, native_retention_days=days)
    w._prune_native(NOW)
check(os.path.exists(g), "retention off by default")
check([RW._days(x) for x in (None, "", "abc", "0", "-3", "3651", "1", " 3 ", "3650")] == [None, None, None, None, None, None, 1, 3, 3650], "env parser")
# the flush path calls it
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native"); old = hour_dir(nd, NOW - 9 * 86400); g = touch(old, "native_1_1_1.jsonl.gz")
w = RW.RawArchiveWriter(Consumer([[Msg(mn(1, a="1"))]]), r, Sink(), decode, to_event, clock=Clock(), max_events=1, native_dir=nd, native_min_free=0, native_retention_days=3)
w.step(); check(not os.path.exists(g) and w.stats["native_rows"] == 1, "a flush prunes old files and still writes the new one")
# a symlinked date directory is never followed (nothing outside the native tree is touched)
outside = tempfile.mkdtemp(); oh = hour_dir(outside, NOW - 9 * 86400); og = touch(oh, "native_1_1_1.jsonl.gz")
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native"); os.makedirs(nd)
os.symlink(os.path.join(outside, datetime.fromtimestamp(NOW - 9 * 86400, timezone.utc).strftime("%Y")), os.path.join(nd, "2020"))
w = RW.RawArchiveWriter(Consumer([]), r, Sink(), decode, to_event, clock=Clock(), native_dir=nd, native_min_free=0, native_retention_days=3)
w._prune_native(NOW); check(os.path.exists(og), "a symlinked directory is not followed")

# ---- native hash chain (tamper evidence)
import native_chain as NC
def mkfile(base, name, data=b"hello"):
    os.makedirs(base, exist_ok=True); p = os.path.join(base, name); open(p, "wb").write(data); return p
nd = tempfile.mkdtemp(); ch = NC.Chain(nd)
check(ch.head == NC.GENESIS and NC.verify(nd)["ok"] is False, "empty chain is not ok and starts at genesis")
f1 = mkfile(os.path.join(nd, "2027/01/02/10"), "native_1_1_1.jsonl.gz", b"one")
f2 = mkfile(os.path.join(nd, "2027/01/02/10"), "native_2_2_2.jsonl.gz", b"two")
f3 = mkfile(os.path.join(nd, "2027/01/02/11"), "native_3_3_3.jsonl.gz", b"three")
h1 = ch.append(f1); h2 = ch.append(f2); h3 = ch.append(f3)
check(len({h1, h2, h3}) == 3 and ch.head == h3, "each link differs and head is the last")
v = NC.verify(nd)
check(v["ok"] and v["entries"] == 3 and v["files_ok"] == 3 and v["chain_breaks"] == 0 and v["head"] == h3 and v["segments"] == 1, "intact chain verifies")
check(NC.link(NC.GENESIS, 0, "a", "b") == NC.link(NC.GENESIS, 0, "a", "b") and NC.link(NC.GENESIS, 0, "a", "b") != NC.link(NC.GENESIS, 1, "a", "b"), "link is deterministic and depends on seq")
# a reopened chain continues
ch2 = NC.Chain(nd); check(ch2.seq == 3 and ch2.head == h3 and not ch2.restart, "reopened chain continues from the last line")
# a changed file
open(f2, "wb").write(b"TWO"); v = NC.verify(nd)
check(not v["ok"] and v["files_changed"] == 1 and v["chain_breaks"] == 0, "a changed file is reported")
open(f2, "wb").write(b"two")
# a deleted file is missing, chain still intact, but not silent
os.remove(f1); v = NC.verify(nd); check(v["files_missing"] == 1 and v["chain_breaks"] == 0 and v["ok"], "a deleted file is counted as missing (expected for pruned hours)")
f1 = mkfile(os.path.join(nd, "2027/01/02/10"), "native_1_1_1.jsonl.gz", b"one")
# an unlisted file
mkfile(os.path.join(nd, "2027/01/02/12"), "native_9_9_9.jsonl.gz", b"x"); v = NC.verify(nd); check(v["unlisted"] == 1, "an unlisted native file is counted")
os.remove(os.path.join(nd, "2027/01/02/12/native_9_9_9.jsonl.gz"))
# edits to the manifest
mp = os.path.join(nd, NC.MANIFEST); lines = open(mp).read().splitlines()
def with_lines(ls):
    open(mp, "w").write("\n".join(ls) + "\n")
d = json.loads(lines[1]); d["sha256"] = "0" * 64; with_lines([lines[0], json.dumps(d), lines[2]])
check(NC.verify(nd)["chain_breaks"] >= 1, "an edited manifest line breaks the chain")
with_lines([lines[0], lines[2]]); check(NC.verify(nd)["chain_breaks"] >= 1, "a removed middle line breaks the chain")
with_lines([lines[0], lines[2], lines[1]]); check(NC.verify(nd)["chain_breaks"] >= 1, "reordered lines break the chain")
with_lines(lines[:2]); v = NC.verify(nd); check(v["chain_breaks"] == 0 and v["entries"] == 2 and v["head"] == h2, "a cut tail is NOT detected by the chain itself: only the anchored head shows it")
with_lines(lines + ["not json"]); v = NC.verify(nd); check(v["unreadable_lines"] == 1 and not v["ok"], "an unreadable line is reported and fails ok")
with_lines(lines)
# forged lines whose own hash is valid but that do not fit the chain: wrong prev, or a jump in seq
L1 = json.loads(lines[1])
wp = dict(L1, prev=NC.GENESIS); wp["chain"] = NC.link(wp["prev"], wp["seq"], wp["file"], wp["sha256"])
with_lines([lines[0], json.dumps(wp), lines[2]]); check(NC.verify(nd)["chain_breaks"] >= 1, "a line with a wrong prev is caught even when its own hash is valid")
js = dict(L1, seq=7); js["chain"] = NC.link(js["prev"], js["seq"], js["file"], js["sha256"])
with_lines([lines[0], json.dumps(js)]); check(NC.verify(nd)["chain_breaks"] >= 1, "a jump in seq is caught even when prev and the hash are valid")
with_lines(lines)
# an unreadable tail starts a visible new segment
open(mp, "a").write("{broken\n"); ch3 = NC.Chain(nd); check(ch3.restart, "unreadable tail -> restart")
f4 = mkfile(os.path.join(nd, "2027/01/02/13"), "native_4_4_4.jsonl.gz", b"four"); ch3.append(f4)
v = NC.verify(nd); check(v["segments"] == 2 and v["unreadable_lines"] == 1, "a restart is a visible second segment")
check(NC.verify(os.path.join(nd, "nope"))["ok"] is False, "a missing directory is not ok and does not raise")
# writer integration: off by default, on with the flag, retention leaves the manifest alone
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native")
w = RW.RawArchiveWriter(Consumer([[Msg(mn(1, a="1"))]]), r, Sink(), decode, to_event, clock=Clock(), max_events=1, native_dir=nd, native_min_free=0)
w.step(); check(not os.path.exists(os.path.join(nd, NC.MANIFEST)) and w.stats["native_chain_links"] == 0, "chain off by default: no manifest")
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native")
w = RW.RawArchiveWriter(Consumer([[Msg(mn(1, a="1"))], [Msg(mn(2, a="2"))]]), r, Sink(), decode, to_event, clock=Clock(), max_events=1, native_dir=nd, native_min_free=0, native_chain=True, native_retention_days=3)
w.step(); w.step()
v = NC.verify(nd); check(w.stats["native_chain_links"] == 2 and v["ok"] and v["entries"] == 2 and v["files_ok"] == 2, "the writer chains each native file")
check(w.stats["native_chain_head"] == v["head"] and w.stats["native_chain_errors"] == 0, "the writer publishes the head it can be anchored with")
oldh = hour_dir(nd, NOW - 9 * 86400); touch(oldh, "native_1_1_1.jsonl.gz"); w._native_pruned_at = None; w._prune_native(NOW)
check(os.path.exists(os.path.join(nd, NC.MANIFEST)), "retention never removes the manifest")
# a chain failure never blocks the archive or the native file
r = tempfile.mkdtemp(); nd = os.path.join(tempfile.mkdtemp(), "native")
w = RW.RawArchiveWriter(Consumer([[Msg(mn(1, a="1"))]]), r, Sink(), decode, to_event, clock=Clock(), max_events=1, native_dir=nd, native_min_free=0, native_chain=True)
orig_append = NC.Chain.append
def bad(self, p): raise OSError("disk")
NC.Chain.append = bad; w.step(); NC.Chain.append = orig_append
check(w.stats["native_chain_errors"] == 1 and w.stats["native_rows"] == 1 and w.stats["rows"] == 1, "a chain failure is counted and does not block")

print("ALL %d CHECKS OK" % ok)
