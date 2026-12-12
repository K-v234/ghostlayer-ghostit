import importlib.util, json, os, sys
from collections import OrderedDict
here = os.path.dirname(os.path.abspath(globals().get("__file__", "x")))
CK = os.path.join(here, "checkpoint.py")
DET = os.path.join(here, "..", "detectors", "internal_fanout_detector.py")
def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path); m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m; spec.loader.exec_module(m); return m
ck = load("ck_under_test", CK); det = load("fanout_under_test", DET)
ok = 0
def chk(c, m):
    global ok
    if not c: print("FAIL:", m); sys.exit(1)
    ok += 1
T = 1_000_000.0
class Eng:
    def __init__(s): s._fanout = det.InternalFanoutDetector(window_sec=3600, min_peers=3); s._pid_comm_cache = {}; s._t1110_failures = {}
class NoDet: pass
def ev(ip, pid=7, m="m1", port=22, comm="python3"):
    return {"type": "connect", "comm": comm, "pid": pid, "dport": port, "daddr": ip, "machine_id": m}
# 1 nothing to dump
chk(ck._dump_fanout(Eng()) == {}, "empty detector dumps nothing")
chk(ck._dump_fanout(NoDet()) == {}, "engine without the detector dumps nothing")
chk(ck._restore_fanout(NoDet(), {"entries": []}, 0, T) == 0, "restore without a detector")
# 2 a restart between peer 2 and peer 3 does not lose the window
a = Eng()
chk(a._fanout.check_event(ev("10.0.0.1"), now=T) is None, "peer 1 silent")
chk(a._fanout.check_event(ev("10.0.0.2"), now=T + 1) is None, "peer 2 silent")
pay = json.loads(json.dumps(ck._dump_fanout(a)))
b = Eng(); n = ck._restore_fanout(b, pay, 30.0, T + 31)
chk(n == 1, "one key restored")
r = b._fanout.check_event(ev("10.0.0.3"), now=T + 60)
chk(r is not None and r.peers == 3 and r.sample == ["10.0.0.1", "10.0.0.2", "10.0.0.3"] and r.ports == [22], "restored detector alerts on peer 3")
chk(Eng()._fanout.check_event(ev("10.0.0.3"), now=T + 60) is None, "a fresh detector stays silent")
# 3 an alert already raised is not repeated after a restart, and a new window alerts again
c = Eng()
for i, ip in enumerate(("10.0.0.1", "10.0.0.2", "10.0.0.3"), 1):
    last = c._fanout.check_event(ev(ip), now=T + i)
chk(last is not None, "alert before the restart")
pay2 = json.loads(json.dumps(ck._dump_fanout(c)))
d = Eng(); chk(ck._restore_fanout(d, pay2, 10.0, T + 20) == 1, "alerted key restored")
chk(d._fanout.check_event(ev("10.0.0.4"), now=T + 30) is None, "no repeat alert inside the window")
chk(len(d._fanout._state[("m1", 7)]["peers"]) == 4, "peer 4 counted")
r1 = [d._fanout.check_event(ev("10.0.1.%d" % i), now=T + 3699 + i) for i in (1, 2, 3)]
chk(r1[0] is None and r1[1] is None and r1[2] is not None, "a new window alerts again")
# 4 stale state is dropped
chk(ck._restore_fanout(Eng(), pay, 3601.0, T + 3601) == 0, "checkpoint older than the window restores nothing")
chk(ck._restore_fanout(Eng(), pay, 100.0, T + 5000) == 0, "peers older than the window restore nothing")
# 5 malformed payloads never raise
for bad in (None, [], "x", 5, {}, {"entries": "x"}, {"entries": [1]}, {"entries": [["m"]]},
            {"entries": [["m", "x", {}, [], None, 0]]}, {"entries": [["m", 1, [], [], None, 0]]}, {"entries": [[1, 1, {}, [], None, 0]]}):
    chk(ck._restore_fanout(Eng(), bad, 0, T) == 0, "malformed payload %r" % (bad,))
# 6 hygiene: bool, nan and future values are skipped
e = Eng()
chk(ck._restore_fanout(e, {"entries": [["m", 1, {"10.0.0.1": True, "10.0.0.2": float("nan"), "10.0.0.3": T + 99999, "10.0.0.4": T}, [22, True, "x"], None, T]]}, 0, T) == 1, "mixed entry")
st = e._fanout._state[("m", 1)]
chk(list(st["peers"]) == ["10.0.0.4"] and st["ports"] == {22}, "only the valid values kept")
# 7 caps
e = Eng()
for i in range(det.MAX_KEYS + 5):
    e._fanout._state[("m", i)] = {"peers": {"10.0.0.1": T}, "ports": {22}, "alerted": None, "last": T}
dd = ck._dump_fanout(e)
chk(len(dd["entries"]) <= ck.FANOUT_MAX_KEYS, "dump key cap")
f = Eng(); chk(ck._restore_fanout(f, json.loads(json.dumps(dd)), 0, T) == min(len(dd["entries"]), det.MAX_KEYS), "restore key cap")
big = {"entries": [["m", 1, {"10.0.%d.%d" % (i // 250, i % 250 + 1): T for i in range(100)}, [22], None, T]]}
g = Eng(); ck._restore_fanout(g, big, 0, T)
chk(len(g._fanout._state[("m", 1)]["peers"]) == det.MAX_PEERS_PER_KEY, "peer cap")
# 8 registered, and restored through the real Checkpointer.load
chk(any(x[0] == "fanout" and x[1] == 1 for x in ck.COMPONENTS), "fanout registered")
class Store:
    def load_all(s): return {"fanout": {"version": 1, "payload": pay, "age_s": 30.0}}
e = Eng(); r = ck.Checkpointer(e, store=Store(), clock=lambda: T + 40).load()
chk(r["fanout"] == 1 and e._fanout.check_event(ev("10.0.0.3"), now=T + 60) is not None, "Checkpointer.load restores fanout")
class Store2:
    def load_all(s): return {"fanout": {"version": 2, "payload": pay, "age_s": 1.0}}
e = Eng(); r = ck.Checkpointer(e, store=Store2(), clock=lambda: T + 40).load()
chk(str(r["fanout"]).startswith("ignored") and not e._fanout._state, "other versions are ignored")
print("OK", ok)
