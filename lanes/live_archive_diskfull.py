"""Disk-full test of the archive writer on a real, tiny, full filesystem (blueprint G8).
Run through scripts/acceptance_live/part_i_disk_full.sh (a throwaway container with a 1 MB tmpfs); the live disk is never touched."""
import errno, glob, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import archive_writer as aw
import pyarrow.parquet as pq

S = os.environ.get("SCRATCH", "/scratch")
FILL = os.path.join(S, "fill.bin")
res = []
def check(ok, what, detail=""):
    res.append(bool(ok)); print("%s|%s|%s" % ("PASS" if ok else "FAIL", what, detail))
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
    return {"alert_id": "df%d" % i, "ts": 1000 + i, "pid": 5, "ppid": 1, "uid": 1000, "gid": 1000, "comm": "detection:R014",
            "type": "detection", "score": 100, "alert": True, "reasons": ["R014"], "file": "x", "daddr": None, "dport": None,
            "machine_id": "vm-test", "customer_id": "cust-1"}
def m(a): return Msg(json.dumps(a).encode())

def is_full():
    p = os.path.join(S, "probe.bin")
    try:
        with open(p, "wb", buffering=0) as f: f.write(b"x")
        return False
    except OSError as e:
        return e.errno == errno.ENOSPC
    finally:
        try: os.remove(p)
        except OSError: pass

def fill_disk():
    with open(FILL, "wb", buffering=0) as f:
        for size in (65536, 4096):
            while True:
                try: f.write(b"x" * size)
                except OSError as e:
                    if e.errno == errno.ENOSPC: break
                    raise

fill_disk()
check(is_full(), "the scratch volume is full (writes fail with ENOSPC)")
sink = Sink(); c = Cons([[m(alert(1)), m(alert(2)), m(alert(3))]])
w = aw.ArchiveWriter(c, S, sink, "fb", clock=lambda: 1795493717.5)
try:
    w.step(); err = None
except Exception as e:
    err = e
check(isinstance(err, OSError), "a write on a full disk raises, it does not pass silently", "%s: %s" % (type(err).__name__, str(err)[:70]))
check(c.commits == 0, "no offset is committed after the failed write", "commits=%d" % c.commits)
check(not sink.calls, "nothing is shipped to the catalogue or ClickHouse", "calls=%d" % len(sink.calls))
parts = glob.glob(os.path.join(S, "alerts", "**", "*.parquet"), recursive=True)
bad = []
for p in parts:
    try: pq.read_table(p)
    except Exception: bad.append(p)
print("INFO|partial Parquet files left behind by the failed write|%d files, %d unreadable" % (len(parts), len(bad)))
os.remove(FILL)
check(not is_full(), "space is available again")
try:
    n = w.step()
except Exception as e:
    n = -1; print("INFO|retry raised|%s" % e)
check(n == 3 and c.commits == 1 and len(sink.calls) == 1, "after space is freed the held alerts are written once and committed", "rows=%s commits=%d shipped=%d" % (n, c.commits, len(sink.calls)))
rows = -1
if sink.calls:
    try: rows = pq.read_table(sink.calls[0][1]).num_rows
    except Exception as e: print("INFO|read back failed|%s" % e)
check(rows == 3, "the new Parquet file reads back with all 3 rows", "rows=%d" % rows)
print("RESULT: %d passed, %d failed" % (sum(res), len(res) - sum(res)))
sys.exit(0 if all(res) else 1)
