import os, sys, unittest
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from model_pipeline.gie import feedback as F

def v(i, verdict="true_positive", tenant="t1", by="a", ev="e", host="h", conf=None):
    if conf is None and verdict in ("false_positive", "benign_admin_activity"):
        conf = ["zz" if by != "zz" else "yy"]            # a benign verdict is only a label with a second person's confirmation
    return dict(confirmed_by=conf or [], incident_id="i%d" % i, tenant_id=tenant, host=host, verdict=verdict, verdict_by=by, evidence=ev, verdict_at="2026-12-%02d" % (1 + i % 20))

class T(unittest.TestCase):
    def test_benign_needs_a_second_person(self):
        out, rep = F.reviewed_labels([v(1, "false_positive", conf=[]), v(2, "false_positive", conf=["a"]), v(3, "benign_admin_activity", conf=["b"]), v(4, "true_positive")], "t1")
        self.assertEqual(sorted(o["incident_id"] for o in out), ["i3", "i4"]); self.assertEqual(rep["unconfirmed_benign"], 2)   # self-confirmation (i2, by a) does not count
        out, rep = F.reviewed_labels([v(1, "false_positive", conf=[])], "t1", require_benign_confirmation=False); self.assertEqual(len(out), 1)

    def test_only_reviewed_and_tenant_scoped(self):
        vs = [v(1), v(2, tenant="t2"), v(3, "uncertain"), v(4, by=""), v(5, ev=""), v(6, "false_positive"), v(7, "benign_admin_activity", by="b")]
        out, rep = F.reviewed_labels(vs, "t1")
        self.assertEqual({o["incident_id"]: o["label"] for o in out}, {"i1": "malicious", "i6": "benign", "i7": "benign"})
        self.assertEqual((rep["other_tenant"], rep["ignored"], rep["no_reviewer_or_evidence"]), (1, 1, 2))

    def test_unknown_verdict_and_missing_tenant(self):
        with self.assertRaises(F.FeedbackError): F.reviewed_labels([v(1, "maybe")], "t1")
        with self.assertRaises(F.FeedbackError): F.reviewed_labels([], "")

    def test_duplicates_and_host_cap(self):
        out, rep = F.reviewed_labels([v(1), v(1)], "t1"); self.assertEqual((len(out), rep["duplicate"]), (1, 1))
        out, rep = F.reviewed_labels([v(i, by="a" if i % 2 else "b") for i in range(8)], "t1", max_per_host=3); self.assertEqual((len(out), rep["host_capped"]), (3, 5))

    def test_single_reviewer_and_dominant_reviewer_quarantined(self):
        out, rep = F.reviewed_labels([v(i, host="h%d" % i) for i in range(12)], "t1"); self.assertEqual(out, []); self.assertEqual(rep["quarantined_reviewers"], ["a"])
        vs = [v(i, by="a", host="h%d" % i) for i in range(9)] + [v(20 + i, by="b", host="g%d" % i) for i in range(3)]
        out, rep = F.reviewed_labels(vs, "t1"); self.assertEqual(rep["quarantined_reviewers"], ["a"]); self.assertTrue(all(o["verdict_by"] == "b" for o in out))

    def test_self_contradiction_quarantines(self):
        vs = [v(1, "true_positive", by="a"), v(1, "false_positive", by="a")]
        out, rep = F.reviewed_labels(vs, "t1"); self.assertEqual(out, [])

    def test_trigger_needs_policy_and_is_candidate_only(self):
        self.assertTrue(F.retrain_trigger({}, min_gap_days=None)["blocked"])
        r = F.retrain_trigger({"new_reviewed_labels": 50}, 1000 * 86400, min_new_reviewed=40, min_gap_days=7, last_candidate_at=900 * 86400)
        self.assertTrue(r["build_candidate"]); self.assertIn("candidate only", r["authority"])
        r = F.retrain_trigger({"new_reviewed_labels": 99}, 1000 * 86400, min_new_reviewed=40, min_gap_days=7, last_candidate_at=999 * 86400)
        self.assertFalse(r["build_candidate"])
        self.assertFalse(F.retrain_trigger({}, 5, min_gap_days=1)["build_candidate"])

    def test_model_prediction_cannot_become_label(self):
        from model_pipeline.gie import dataset as D
        with self.assertRaises(D.BadRow):
            D.parse_row({"label": "malicious", "label_provenance": {"kind": "model_predicted"}})

if __name__ == "__main__": unittest.main()
