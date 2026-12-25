import os, pickle, tempfile, threading, time, unittest
import numpy as np
from sklearn.ensemble import IsolationForest
import sys, types
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
for _n, _p in (("detection", "detection"), ("detection.behavioral", "detection/behavioral")):
    if _n not in sys.modules:  # load only these modules, not the whole engine package
        _m = types.ModuleType(_n); _m.__path__ = [os.path.join(ROOT, _p)]; sys.modules[_n] = _m
from detection.behavioral import isolation_forest as M
from detection.behavioral.features import BEHAVIORAL_FEATURES

def vec(i):
    return {f: float((i * 7 + k) % 13) for k, f in enumerate(BEHAVIORAL_FEATURES)}

class SlowForest:
    fits = 0
    def __init__(self, **kw): self.n_jobs = kw.get("n_jobs")
    def fit(self, X): SlowForest.fits += 1; time.sleep(0.5); return self
    def score_samples(self, v): return [0.0]

class IForestAsync(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); os.environ["GHOST_MODEL_HMAC_KEY_FILE"] = os.path.join(self.d, "k.key"); self.old = M.MODEL_PATH; M.MODEL_PATH = os.path.join(self.d, "m.pkl")
        self.oldcls = M.IsolationForest; SlowForest.fits = 0
    def tearDown(self):
        os.environ.pop("GHOST_MODEL_HMAC_KEY_FILE", None)
        M.MODEL_PATH = self.old; M.IsolationForest = self.oldcls
    def fill(self, g, n=60):
        g.training_data = [[vec(i)[f] for f in BEHAVIORAL_FEATURES] for i in range(n)]

    def test_loaded_model_is_single_threaded(self):
        m = IsolationForest(n_estimators=10, random_state=1, n_jobs=-1).fit(np.random.rand(80, len(BEHAVIORAL_FEATURES)))
        with open(M.MODEL_PATH, "wb") as fh: pickle.dump(m, fh)
        from detection.behavioral import model_integrity as MI
        MI.sign(M.MODEL_PATH)        # an unsigned file is refused by design (DET-10)
        g = M.GhostIsolationForest()
        self.assertIsNotNone(g.model); self.assertEqual(g.model.n_jobs, 1)
    def test_train_sets_single_thread_model_and_atomic_save(self):
        g = M.GhostIsolationForest(); self.fill(g); g.train()
        self.assertEqual(g.model.n_jobs, 1)
        self.assertTrue(os.path.exists(M.MODEL_PATH)); self.assertFalse(os.path.exists(M.MODEL_PATH + ".tmp"))
        self.assertEqual(M.GhostIsolationForest().model.n_jobs, 1)
    def test_train_async_returns_at_once_and_runs_one_fit(self):
        M.IsolationForest = SlowForest
        g = M.GhostIsolationForest(); self.fill(g); g._save = lambda: None
        t = time.time(); g.train_async(); g.train_async(); g.train_async(); dt = time.time() - t
        self.assertLess(dt, 0.2); self.assertIsNone(g.model)
        self.assertEqual(g.score(vec(1)), 0.0)  # scoring while the fit runs: old (no) model, no wait
        for _ in range(60):
            if g.model is not None and not g._training: break
            time.sleep(0.1)
        self.assertIsNotNone(g.model); self.assertEqual(SlowForest.fits, 1)
    def test_too_few_samples_does_not_start_a_thread(self):
        g = M.GhostIsolationForest(); self.fill(g, 10); before = threading.active_count(); g.train_async()
        self.assertEqual(threading.active_count(), before); self.assertFalse(g._training)
    def test_milestone_uses_async(self):
        g = M.GhostIsolationForest(); called = []
        g.train_async = lambda: called.append(1)
        for i in range(100): g.add_sample(vec(i))
        self.assertEqual(called, [1])

    def test_full_buffer_does_not_retrain_on_every_sample(self):
        g = M.GhostIsolationForest(); called = []
        g.train_async = lambda: called.append(1)
        g.training_data = [[0.0] * len(BEHAVIORAL_FEATURES) for _ in range(5000)]
        for i in range(20): g.add_sample(vec(i))
        self.assertEqual(called, [])
        self.assertEqual(len(g.training_data), 5000)
    def test_each_milestone_trains_once(self):
        g = M.GhostIsolationForest(); called = []
        g.train_async = lambda: called.append(len(g.training_data))
        for i in range(5100): g.add_sample(vec(i))
        self.assertEqual(called, [100, 250, 500, 1000, 2500, 5000])

if __name__ == "__main__":
    unittest.main()
