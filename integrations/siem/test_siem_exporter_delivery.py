"""Assertion script: the SIEM high-water mark moves only after delivery (SIEM-01)."""
import json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import siem_exporter as S

def mk(state, up):
    e = S.SIEMExporter("http://x", "h", 1, state_file=state)
    e._fetch_new_alerts_raw = None
    sent = []
    e._send_to_siem = lambda line: (sent.append(line) or True) if up[0] else False
    return e, sent

def feed(e, ids):
    import urllib.request
    class R:
        def __init__(s, b): s.b = b
        def read(s): return s.b
        def __enter__(s): return s
        def __exit__(s, *a): pass
    S.urllib.request.urlopen = lambda req, timeout=0: R(json.dumps({"alerts": [{"id": i, "severity": "high", "rule": "r"} for i in ids]}).encode())

d = tempfile.mkdtemp(); st = d + "/s.json"; up = [False]
e, sent = mk(st, up); feed(e, [3, 1, 2])
assert e.export_once() == 0 and e._max_seen_id == 0, "an outage must not move the mark"
assert not os.path.exists(st) or json.load(open(st))["max_seen_id"] == 0
up[0] = True
assert e.export_once() == 3 and e._max_seen_id == 3, "after recovery every alert is sent"
assert json.load(open(st))["max_seen_id"] == 3
# partial failure: the second alert fails, the first is kept as done, the rest wait
calls = []; fail_second = [True]
e2, _ = mk(d + "/s2.json", [True])
e2._send_to_siem = lambda line: (calls.append(1) or not (fail_second[0] and len(calls) == 2))
feed(e2, [1, 2, 3])
assert e2.export_once() == 1 and e2._max_seen_id == 1, "stops at the first failure"
fail_second[0] = False
feed(e2, [1, 2, 3]); assert e2.export_once() == 2 and e2._max_seen_id == 3, "resumes from the failed alert"
e3, sent3 = mk(st, [True]); assert e3._max_seen_id == 3, "restart keeps the mark"
print("ALL PASSED")
