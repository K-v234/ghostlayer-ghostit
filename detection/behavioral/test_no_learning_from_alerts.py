"""AI-04: a window that alerts is never fed to the Isolation Forest, the drift statistics or the entity baseline.
Run: python3 detection/behavioral/test_no_learning_from_alerts.py"""
import os, sys, tempfile
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, ROOT)
import types
for _n, _p in (("detection", "detection"), ("detection.behavioral", "detection/behavioral")):
    if _n not in sys.modules:  # load only these modules, not the whole detection package
        _m = types.ModuleType(_n); _m.__path__ = [os.path.join(ROOT, _p)]; sys.modules[_n] = _m
os.environ["GHOST_BASELINE_DIR"] = tempfile.mkdtemp()
from detection.behavioral import engine as E
from detection.behavioral.features import BEHAVIORAL_FEATURES

class Win:
    def compute(self): return {f: 5.0 for f in BEHAVIORAL_FEATURES}

class Tracker:
    def peek(self, v): return 2.0

class FakeBaseline:
    def __init__(self, score): self.score, self.updates = score, 0
    trackers = {f: Tracker() for f in BEHAVIORAL_FEATURES}
    def anomaly_score(self, fv): return self.score
    def update(self, fv): self.updates += 1; return {f: 0.1 for f in fv}

class FakeForest:
    def __init__(self): self.samples = 0
    def add_sample(self, fv): self.samples += 1
    def score_primary(self, fv): return 0.0
    def shadow_compare(self, *a): pass

psi_calls = []
E.psi_detector.add_sample = lambda v: psi_calls.append(v)
E.cross_entity_auditor.record = lambda *a: None
eng = E.BehavioralAIEngine.__new__(E.BehavioralAIEngine)
eng._cade = {}; eng.stats_unlearned = 0
eng._iso_forest = FakeForest()

normal = FakeBaseline(0.0)
assert eng._flush_window("t:m:bash:1", Win(), normal) is None
assert (eng._iso_forest.samples, normal.updates, len(psi_calls)) == (1, 1, 1), "normal window is learned"

bad = FakeBaseline(0.99)
alert = eng._flush_window("t:m:bash:1", Win(), bad)
assert alert is not None and alert.top_features, "alert still produced with top features"
assert (eng._iso_forest.samples, bad.updates, len(psi_calls)) == (1, 0, 1), "alerted window not learned"
assert eng.stats_unlearned == 1
# Review log (opt-in): BOTH windows are recorded with identity and the alert flag, and logging changes nothing about learning (AI-04 numbers above hold).
import json
rl = os.path.join(tempfile.mkdtemp(), "review.jsonl"); os.environ["GHOST_REVIEW_LOG"] = rl
eng._ident = {"t:m:bash:1": ("t", "m")}
n_s, n_u, n_p = eng._iso_forest.samples, normal.updates, len(psi_calls)
assert eng._flush_window("t:m:bash:1", Win(), normal) is None
assert eng._flush_window("t:m:bash:1", Win(), bad) is not None
assert (eng._iso_forest.samples, normal.updates, bad.updates, len(psi_calls)) == (n_s + 1, n_u + 1, 0, n_p + 1), "logging must not change what is learned"
lines = [json.loads(x) for x in open(rl)]
assert [l["alerted"] for l in lines] == [False, True] and all(l["tenant_id"] == "t" and l["machine_id"] == "m" and l["entity"] == "t:m:bash:1" for l in lines)
del os.environ["GHOST_REVIEW_LOG"]
eng2 = E.BehavioralAIEngine.__new__(E.BehavioralAIEngine); eng2._cade = {}; eng2.stats_unlearned = 0; eng2._iso_forest = FakeForest()   # no _ident attribute at all: must not break
assert eng2._flush_window("x", Win(), FakeBaseline(0.0)) is None
print("ALL PASSED")
