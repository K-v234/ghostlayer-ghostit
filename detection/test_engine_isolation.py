"""WI-PL-02: a poison event must not abort the cycle. Fault injection through the real engine: events that make a detector raise
(score is a string) are mixed into the golden corpus; the golden alerts must be unchanged, the errors counted and the events quarantined."""
import os, sys, json, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
POISON = os.path.join(tempfile.mkdtemp(prefix="poison_"), "poison.jsonl")
os.environ["GHOST_POISON_FILE"] = POISON
import test_engine_golden as G   # sets env, imports the real engine
E = G.E

def run(extra):
    sent = []
    E.send_to_pipeline = lambda d, h, p: sent.extend(d)
    eng = E.DetectionEngine("http://x", 1, 100, "127.0.0.1", 1)
    eng._ja4._c2_hashes.add(eng._ja4.compute_ja4(G.C2_HELLO))
    cor = G.corpus()
    mid = len(cor) // 2
    cor = cor[:mid] + extra + cor[mid:]
    eng._fetch_new = lambda: cor
    eng._fetch_supplemental = lambda: []
    n = eng.run_once()
    return eng, n, sent

bad = [G.ev(900 + i, score="not-a-number") for i in range(3)]
eng, n, sent = run(bad)
assert eng.event_errors == 3, eng.event_errors
want = json.load(open(G.GOLDEN))
assert len(sent) == len(want) and n == len(want), (len(sent), n, len(want))      # the other events were analysed as before
lines = [json.loads(x) for x in open(POISON)]
assert len(lines) == 3 and all("TypeError" in x["error"] and '"id": "e90' in x["event"] for x in lines), lines
import metrics_server as M
assert ("ghostit_detection_event_errors_total", 3) in [(r[0], r[3]) for r in M.collect(eng)]
# a clean run counts nothing
eng2, n2, _ = run([])
assert eng2.event_errors == 0
print("engine isolation test: ok")
