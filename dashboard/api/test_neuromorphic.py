"""python3 -m unittest test_neuromorphic   (run in dashboard/api; stdlib only)"""
import json, os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "snn"))
import export_evidence as X
import neuromorphic as N


def method(a, b, det, ms):
    return {"auroc_vs_benign_controls": a, "auroc_vs_ordinary": b, "fpr_benign_controls": 0.0, "fpr_ordinary": 0.0,
            "adversarial_runs_detected": det, "ms_per_bucket": ms, "per_run": {"ben_cpu_1": {}, "adv_ransom_1": {}, "adv_scan_1": {}, "ben_net_1": {}}}


REPORT = {"train_buckets": 10, "fit_buckets": 8, "calibration_buckets": 2, "heldout_buckets": 5, "adversarial_buckets": 2,
          "benign_control_buckets": 2, "ordinary_buckets": 1, "peak_rss_mb": 142.546875,
          "methods": {"snn": dict(method(0.8018465, 0.9602556, 0, 0.24969), firing_rate=0.4675214),
                      "rate_zscore": method(0.5, 0.9, 0, 0.0004), "mahalanobis": method(0.74, 0.98, 2, 0.002), "ewma_mahalanobis": method(0.69, 0.95, 1, 0.004)},
          "model_artifact": {"version": "snn-1", "sha256": "ab" * 32, "n": 256, "n_in": 23}, "decision": {"promote": False, "reasons": ["not better"]}}


class T(unittest.TestCase):
    def test_export_copies_numbers_and_counts_runs(self):
        e = X.build(REPORT)
        snn = next(m for m in e["methods"] if m["key"] == "snn")
        self.assertEqual((snn["auroc_vs_benign_controls"], snn["auroc_vs_ordinary"]), (0.802, 0.96))
        self.assertEqual(e["runs"], {"adversarial": 2, "benign_controls": 2})
        self.assertEqual(e["cost"]["peak_rss_mb"], 142.5)
        self.assertFalse(e["decision"]["promote"]); self.assertFalse(e["model"]["promoted"])
        json.dumps(e)

    def test_overview_states_the_runtime_honestly(self):
        o = N.overview(X.build(REPORT))
        self.assertTrue(o["available"]); self.assertFalse(o["runtime"]["wired"]); self.assertFalse(o["runtime"]["raises_alerts"])

    def test_missing_evidence_is_reported_not_invented(self):
        o = N.overview(N.load_evidence("/nonexistent/x.json"))
        self.assertFalse(o["available"]); self.assertNotIn("methods", o)

    def test_shipped_evidence_file_is_consistent(self):
        e = N.load_evidence()
        self.assertIsNotNone(e)
        self.assertFalse(e["decision"]["promote"])
        self.assertEqual([m["key"] for m in e["methods"]], ["snn", "rate_zscore", "mahalanobis", "ewma_mahalanobis"])
        self.assertEqual(e["runs"]["adversarial"], 6)
        self.assertEqual(e["model"]["version"], "snn-1")
        self.assertTrue(e["caveats"]); self.assertTrue(e["other_models"]["rows"])


if __name__ == "__main__":
    unittest.main()
