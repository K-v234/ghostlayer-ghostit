import os
import unittest

os.environ["GHOST_ONNX_SHADOW"] = "1"
os.environ.pop("GHOST_ONNX_SCORING", None)
from detection.behavioral.isolation_forest import GhostIsolationForest


class Fake:
    def __init__(self, v): self.v = v
    def infer(self, vec): return {"available": True, "score": self.v}


class Boom:
    def infer(self, vec): raise RuntimeError("boom")


class Shadow(unittest.TestCase):
    def mk(self, rt):
        f = GhostIsolationForest(); f._onnx_runtime = rt; return f

    def test_counts_where_onnx_would_alert_and_sklearn_would_not(self):
        f = self.mk(Fake(1.0))
        f.shadow_compare({}, 0.0, 0.5, 0.6)          # sklearn: 0.5 < 0.6 ; onnx: 0.7*0.5+0.3 = 0.65 >= 0.6
        self.assertEqual((f._sh["only_on"], f._sh["only_sk"], f._sh["both"]), (1, 0, 0))

    def test_agreement_is_counted(self):
        f = self.mk(Fake(0.9))
        f.shadow_compare({}, 0.9, 0.9, 0.6)
        self.assertEqual(f._sh["both"], 1)

    def test_a_failing_runtime_never_raises(self):
        f = self.mk(Boom())
        f.shadow_compare({}, 0.5, 0.5, 0.6)

    def test_off_when_not_enabled(self):
        f = self.mk(Fake(1.0)); f._shadow_on = False
        f.shadow_compare({}, 0.0, 0.5, 0.6)
        self.assertIsNone(f._sh)


if __name__ == "__main__":
    unittest.main()
