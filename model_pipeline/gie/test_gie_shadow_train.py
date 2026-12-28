import json, os, tempfile, unittest
from unittest import mock
from model_pipeline.gie import shadow_train as T


class Train(unittest.TestCase):
    def test_refuses_synthetic_and_customer_sources(self):
        for kind in ("synthetic", "customer", "simulated_lab"):
            with mock.patch.object(T.D, "verify_dataset", return_value={"source_kind": kind}):
                with self.assertRaises(SystemExit) as c:
                    T.train("x", "linux")
                self.assertIn("BLOCKED", str(c.exception))

    def test_refuses_unknown_platform(self):
        with self.assertRaises(SystemExit):
            T.train("x", "macos")

    def test_fits_on_benign_trusted_windows_and_records_provenance(self):
        import random
        random.seed(1)

        class Rec:
            def __init__(self):
                self.values = [random.gauss(10, 2) for _ in range(18)]
                self.observed = [True] * 18

        class Row:
            def __init__(self, label="benign"):
                self.record, self.label, self.trusted, self.family = Rec(), label, True, "x"

        split = {"train": [Row() for _ in range(80)], "val": [Row() for _ in range(80)], "test": [], "holdout": []}
        man = {"source_kind": "observed_lab", "feature_schema_id": "ghost.behaviour.v4", "dataset_id": "d", "manifest_sha256": "ab" * 32, "claims_allowed": True}
        with mock.patch.object(T.D, "verify_dataset", return_value=man), mock.patch.object(T.D, "load_rows", return_value=([], {})), \
                mock.patch.object(T.S, "split_rows", return_value=split), mock.patch.object(T.S, "assert_no_leakage"):
            b = T.train("x", "windows")
        self.assertEqual(b["platform"], "windows")
        self.assertEqual(b["schema"], "ghost.behaviour.v4")
        self.assertEqual(len(b["med"]), 18)
        self.assertEqual(b["trained_on"]["source_kind"], "observed_lab")
        self.assertTrue(b["model_id"].startswith("fcz-"))
        self.assertGreater(b["threshold"], 0)

    def test_a_long_quiet_baseline_feeds_both_train_and_validation(self):
        import random
        random.seed(2)

        class Rec:
            def __init__(self):
                self.values = [random.gauss(5, 1) for _ in range(18)]
                self.observed = [True] * 18

        class Row:
            def __init__(self, family):
                self.record, self.label, self.trusted, self.family, self.scenario_id = Rec(), "benign", True, family, family

        rows = [Row("baseline") for _ in range(300)]
        split = {"train": [], "val": [], "test": [], "holdout": []}
        man = {"source_kind": "observed_lab", "feature_schema_id": "ghost.behaviour.v4", "dataset_id": "d", "manifest_sha256": "cd" * 32, "claims_allowed": True}
        with mock.patch.object(T.D, "verify_dataset", return_value=man), mock.patch.object(T.D, "load_rows", return_value=(rows, {})), \
                mock.patch.object(T.S, "split_rows", return_value=split), mock.patch.object(T.S, "assert_no_leakage"):
            b = T.train(["a", "b"], "linux")
        self.assertEqual(b["trained_on"]["benign_train"] + b["trained_on"]["benign_val"], 600)
        self.assertGreater(b["trained_on"]["benign_val"], 100)
        self.assertEqual(b["trained_on"]["dataset_id"], "d+d")


if __name__ == "__main__":
    unittest.main()
