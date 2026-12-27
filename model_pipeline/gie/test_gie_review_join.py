import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from model_pipeline.gie import feedback as F, dataset as D, review_join as J
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "detection", "behavioral"))
import review_log as RL   # noqa: E402  (top-level import: the detection package pulls in the whole engine)
from feature_record import NAMES   # noqa: E402

FV = {n: float(i) for i, n in enumerate(NAMES)}
T0 = 1_800_000_000.0

def verdict(i, v="false_positive", tenant="t1", by="a", host="m1"):
    return dict(incident_id="i%d" % i, tenant_id=tenant, host=host, verdict=v, verdict_by=by, evidence="checked", verdict_at="2026-12-27", confirmed_by=["c"])

def alert(i, entity="t1:m1:python3:0", t=T0 + 0.3):
    return {"incident_id": "i%d" % i, "comm": "behavioral-ai:" + entity, "ts": t}

class Join(unittest.TestCase):
    def windows(self, **kw):
        p = tempfile.mktemp(); os.environ["GHOST_REVIEW_LOG"] = p
        try:
            RL.log_window("t1:m1:python3:0", FV, 0.9, kw.get("alerted", True), kw.get("tenant", "t1"), "m1", ts=T0)
        finally: os.environ.pop("GHOST_REVIEW_LOG")
        ws, _ = J.load_windows(p); os.remove(p); return ws

    def test_a_false_positive_verdict_becomes_a_benign_row_end_to_end(self):
        acc, _ = F.reviewed_labels([verdict(i, by="a" if i % 2 else "b", host="m%d" % i) for i in range(1, 5)] + [verdict(9)], "t1")
        ws = self.windows()
        by, rep = J.records_by_incident([a for a in acc if a["incident_id"] == "i9"], ws, [alert(9)])
        self.assertEqual((rep["matched_windows"], rep["incidents_with_data"]), (1, 1))
        rows = F.to_dataset_rows([a for a in acc if a["incident_id"] == "i9"], by, D)
        self.assertEqual(len(rows), 1); self.assertEqual(rows[0].label, "benign"); self.assertEqual(rows[0].prov["kind"], "analyst_reviewed")

    def test_no_window_means_no_row_not_an_invented_one(self):
        by, rep = J.records_by_incident([verdict(1)], [], [alert(1)])
        self.assertEqual((by, rep["alerts_without_window"], rep["incidents_without_data"]), ({}, 1, 1))

    def test_wrong_tenant_entity_time_or_unalerted_window_never_matches(self):
        v = [dict(verdict(1), label="benign")]
        for ws, al in ((self.windows(tenant="t2"), alert(1)), (self.windows(), alert(1, entity="t1:m1:other:0")), (self.windows(), alert(1, t=T0 + 60)), (self.windows(alerted=False), alert(1))):
            by, rep = J.records_by_incident(v, ws, [al]); self.assertEqual(by, {})
        by, rep = J.records_by_incident(v, self.windows(tenant=""), [alert(1)]); self.assertEqual((by, rep["window_without_tenant"]), ({}, 1))

    def test_a_window_is_used_for_one_incident_only_and_other_alerts_are_counted(self):
        ws = self.windows()
        by, rep = J.records_by_incident([verdict(1), verdict(2)], ws, [alert(1), alert(2), {"incident_id": "i1", "comm": "bash", "ts": T0}])
        self.assertEqual(sorted(by), ["i1"]); self.assertEqual((rep["alerts_not_behavioural"], rep["alerts_without_window"]), (1, 1))

    def test_time_formats(self):
        self.assertAlmostEqual(J._epoch(int(T0 * 1e9)), T0, 1); self.assertAlmostEqual(J._epoch(int(T0 * 1e3)), T0, 1)
        self.assertAlmostEqual(J._epoch("2027-01-15T08:00:00Z"), 1800000000.0, -6)

if __name__ == "__main__":
    unittest.main()
