"""The ONNX runtime maps a model's own offset (ghost_offset metadata) back to score_samples before normalising."""
import os, shutil, tempfile, unittest
import numpy as np
from sklearn.ensemble import IsolationForest
try:
    from skl2onnx import to_onnx
    from skl2onnx.common.data_types import FloatTensorType
    HAVE = True
except Exception:
    HAVE = False


def build(path, with_offset):
    rng = np.random.RandomState(0)
    X = np.abs(rng.normal(size=(400, 17))) * 10
    m = IsolationForest(n_estimators=50, max_samples=128, random_state=0, n_jobs=1).fit(X)
    onx = to_onnx(m, initial_types=[("X", FloatTensorType([None, 17]))], target_opset={"": 15, "ai.onnx.ml": 3})
    if with_offset:
        prop = onx.metadata_props.add(); prop.key = "ghost_offset"; prop.value = repr(float(m.offset_))
    open(path, "wb").write(onx.SerializeToString())
    return m, X


@unittest.skipUnless(HAVE, "skl2onnx not installed")
class RuntimeOffset(unittest.TestCase):
    def setUp(self):
        from inference import runtime
        self.rt = runtime; self.dir = tempfile.mkdtemp()
        self._saved = (runtime.MODELS_DIR, runtime.verify_model)
        runtime.MODELS_DIR = self.dir; runtime.verify_model = lambda p: None

    def tearDown(self):
        self.rt.MODELS_DIR, self.rt.verify_model = self._saved
        shutil.rmtree(self.dir, ignore_errors=True)

    def test_offset_model_matches_the_sklearn_scale(self):
        m, X = build(os.path.join(self.dir, "iso_a.onnx"), True)
        r = self.rt.GhostONNXRuntime("iso_a")
        for v in X[:25]:
            expect = float(np.clip(1.0 - (m.score_samples(v.reshape(1, -1))[0] + 0.5), 0.0, 1.0))
            self.assertAlmostEqual(r.infer(list(v))["score"], expect, places=3)

    def test_model_without_offset_keeps_the_legacy_formula(self):
        m, X = build(os.path.join(self.dir, "iso_b.onnx"), False)
        r = self.rt.GhostONNXRuntime("iso_b")
        self.assertIsNone(r._offset)
        for v in X[:25]:
            d = float(m.decision_function(v.reshape(1, -1))[0])
            self.assertAlmostEqual(r.infer(list(v))["score"], float(np.clip(1.0 - (d + 0.5), 0.0, 1.0)), places=3)

    def test_offset_is_read_from_the_model_itself(self):
        m, _ = build(os.path.join(self.dir, "iso_c.onnx"), True)
        r = self.rt.GhostONNXRuntime("iso_c")
        self.assertAlmostEqual(r._offset, float(m.offset_), places=9)


if __name__ == "__main__":
    unittest.main()
