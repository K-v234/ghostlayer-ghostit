"""GIE-001 reproduction: the record GhostIsolationForest._log_vector really writes, fed to model_pipeline/train.load_training_data.
Before the fix every value came out 0.0 while the rows counted as 'real' samples. This test uses the ACTUAL writer, not a hand-made line."""
import json
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [ROOT, os.path.join(ROOT, "pipeline"), os.path.join(ROOT, "detection")]
os.environ.setdefault("GHOST_INTERNAL_SECRET", "test-only")
D = tempfile.mkdtemp(prefix="gie001_")
os.environ["GHOST_FV_LOG"] = os.path.join(D, "behavioral_vectors.jsonl")
from detection.behavioral.features import BEHAVIORAL_FEATURES  # noqa: E402
from detection.behavioral.isolation_forest import GhostIsolationForest  # noqa: E402
from model_pipeline import train  # noqa: E402


def write_real(n):
    f = GhostIsolationForest()
    rows = []
    for i in range(n):
        fv = {name: float(i + 1 + j) for j, name in enumerate(BEHAVIORAL_FEATURES)}
        fv["active_hours_deviation"] = 0.0
        fv["session_duration_z"] = 0.0
        f._log_vector(fv)
        rows.append([fv[x] for x in BEHAVIORAL_FEATURES])
    return rows


class Gie001(unittest.TestCase):
    def test_logger_output_loads_into_the_trainer_without_loss(self):
        want = write_real(150)
        train.DATA_DIR = D
        os.replace(os.environ["GHOST_FV_LOG"], os.path.join(D, "feature_vectors.jsonl"))
        X = train.load_training_data()
        self.assertEqual(X.shape, (150, 17))
        self.assertEqual([float(x) for x in X[0]], want[0])
        self.assertEqual([float(x) for x in X[-1]], want[-1])
        self.assertGreater(float(abs(X).sum()), 0.0, "all-zero matrix: the GIE-001 mismatch")

    def test_a_legacy_log_without_provenance_cannot_be_signed_as_real(self):
        """Old lines carry no sample_kind: they load (values intact) but the data source is 'unknown', so the signing guard refuses."""
        from model_pipeline.signing_guard import check, SigningRefused
        with open(os.path.join(D, "feature_vectors.jsonl"), "w") as fh:
            for i in range(120):
                fh.write(json.dumps({"ts": 1790000000 + i, "v": [float(i + 1)] * 17}) + "\n")
        train.DATA_DIR = D
        X = train.load_training_data()
        self.assertEqual(X.shape, (120, 17)); self.assertEqual(train._DATA_SOURCE["value"], "unknown")
        with self.assertRaises(SigningRefused):
            check(train._DATA_SOURCE["value"], allow_synthetic=False, profile="production")

    def test_malformed_rows_do_not_count_toward_the_real_sample_minimum(self):
        with open(os.path.join(D, "feature_vectors.jsonl"), "w") as fh:
            for i in range(150):                                   # named rows missing 16 of 17 features: used to load as 150 'real' zero rows
                fh.write(json.dumps({"ts": 1790000000 + i, "proc_spawn_rate": 1.0}) + "\n")
        train.DATA_DIR = D
        train.load_training_data()
        self.assertEqual(train._DATA_SOURCE["value"], "synthetic")          # fell back, did not pretend
        self.assertEqual(train._LOAD_REPORT["rejected"], {"named_record_missing_features": 150})


if __name__ == "__main__":
    unittest.main()
