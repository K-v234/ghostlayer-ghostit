import importlib.util, json, os, sys, types
here = os.path.dirname(os.path.abspath(globals().get("__file__", "x")))
CK = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "checkpoint.py")
DET = sys.argv[2] if len(sys.argv) > 2 else os.path.join(here, "..", "detectors", "memory_exploit_detector.py")
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m; spec.loader.exec_module(m); return m
ck = load("ck_under_test", CK); det = load("memx_under_test", DET)
ok = 0
def chk(c, m):
    global ok
    if not c: print("FAIL:", m); sys.exit(1)
    ok += 1
class Eng:
    def __init__(s): s._memory_exploit = det.MemoryExploitDetector(); s._pid_comm_cache = {}; s._t1110_failures = {}
def feed(d, comm, n, pid=1, t0=1000.0):
    first = None
    for i in range(n):
        a = d.check_event({"type": "mmap_exec", "pid": pid, "comm": comm}, now=t0 + i * 0.001)
        if a and first is None: first = i + 1
    return first
# 1 an empty detector dumps nothing (a failed load can never overwrite a good checkpoint)
chk(ck._dump_c9(Eng()) == {}, "empty dump")
# 2 round trip through JSON restores samples AND limits
a = Eng()
for _ in range(30): a._memory_exploit._learn("python3", 26)
for _ in range(25): a._memory_exploit._learn("runc", 2)
pay = json.loads(json.dumps(ck._dump_c9(a)))
chk(set(pay) == {"python3", "runc"}, "both programs dumped")
b = Eng(); n = ck._restore_c9(b, pay, 1e9, 0)      # age is irrelevant: baselines do not expire
chk(n == 2, "restore count")
chk({k: list(v) for k, v in b._memory_exploit._samples.items()} == {k: list(v) for k, v in a._memory_exploit._samples.items()}, "samples equal")
chk(b._memory_exploit._limits == a._memory_exploit._limits and len(a._memory_exploit._limits) == 2, "limits recomputed identically")
# 2b dump hygiene: programs with nothing valid are omitted, many programs are all kept, junk values are skipped
from collections import deque as _dq
e = Eng()
for i in range(10): e._memory_exploit._samples["prog%d" % i] = _dq([i + 1, i + 2])
e._memory_exploit._samples["junk"] = _dq([0, -3])
e._memory_exploit._samples["mixed"] = _dq([float("inf"), True, float("nan"), 7])
d = ck._dump_c9(e)
chk(len(d) == 11 and "junk" not in d, "all valid programs kept, empty ones omitted")
chk(d["mixed"] == [7], "non-numeric, infinite and boolean values skipped")
class NoDet: pass
nd = NoDet(); nd._memory_exploit = None
chk(ck._dump_c9(nd) == {} and ck._dump_c9(NoDet()) == {}, "no detector dumps nothing")
# 3 behaviour: restored detector uses the learned limit; a fresh one stays silent below its ceiling
fresh = det.MemoryExploitDetector()
chk(feed(fresh, "python3", 300) is None, "fresh JIT program silent at 300")
chk(feed(b._memory_exploit, "python3", 300) == 79, "restored JIT alerts at limit+1 (78)")
chk(feed(det.MemoryExploitDetector(), "runc", 100) is None, "fresh native silent at 100")
chk(feed(b._memory_exploit, "runc", 100) == 19, "restored native alerts at limit+1 (18)")
# 4 malformed payloads never raise and keep only valid numbers
for bad in (None, [], "x", 5, {"x": "abc"}, {"x": []}, {1: [5]}):
    chk(ck._restore_c9(Eng(), bad, 0, 0) == 0, "malformed payload %r" % (bad,))
e = Eng()
chk(ck._restore_c9(e, {"p": [True, float("nan"), float("inf"), -1, 0, "a", None, 5]}, 0, 0) == 1, "mixed values")
chk(list(e._memory_exploit._samples["p"]) == [5], "only the valid number kept")
# 5 caps come from the detector itself
e = Eng(); cap = det.SAMPLE_CAP
ck._restore_c9(e, {"big": list(range(1, cap + 50))}, 0, 0)
chk(len(e._memory_exploit._samples["big"]) == cap and list(e._memory_exploit._samples["big"])[-1] == cap + 49 and list(e._memory_exploit._samples["big"])[0] == 50, "sample cap keeps the newest")
e = Eng(); many = {"c%d" % i: [3] for i in range(det.MAX_COMMS + 7)}
ck._restore_c9(e, many, 0, 0)
chk(len(e._memory_exploit._samples) == det.MAX_COMMS, "program cap")
chk(len(ck._dump_c9(e)) <= ck.C9_MAX_COMMS, "dump cap")
# 6 registered as a component and restored through the real Checkpointer.load, whatever the age
chk(any(c[0] == "c9" and c[1] == 1 for c in ck.COMPONENTS), "c9 registered")
class Store:
    def load_all(s): return {"c9": {"version": 1, "payload": pay, "age_s": 999999.0}}
e = Eng(); r = ck.Checkpointer(e, store=Store()).load()
chk(r["c9"] == 2 and feed(e._memory_exploit, "python3", 300) == 79, "Checkpointer.load restores c9")
class Store2:
    def load_all(s): return {"c9": {"version": 2, "payload": pay, "age_s": 1.0}}
e = Eng(); r = ck.Checkpointer(e, store=Store2()).load()
chk(str(r["c9"]).startswith("ignored") and not e._memory_exploit._samples, "other versions are ignored")
print("OK", ok)
