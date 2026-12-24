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
print("ALL PASSED")
