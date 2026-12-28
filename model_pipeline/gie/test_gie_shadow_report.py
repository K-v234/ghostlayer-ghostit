import json, os, tempfile, time, unittest
from model_pipeline.gie import shadow_report as R


class Report(unittest.TestCase):
    def test_counts_unavailable_separately_and_names_the_pushing_feature(self):
        t = time.time()
        rows = [{"machine": "m", "status": "ok", "flag": True, "active_alerts": 0, "candidate": 3.0, "top": [["write_ext_diversity", 0.004, 0.0, 3.0]], "t": t},
                {"machine": "m", "status": "ok", "flag": False, "active_alerts": 1, "candidate": 0.4, "top": [["network_conn_rate", 1, 1, 0.4]], "t": t},
                {"machine": "m", "status": "unavailable", "t": t}]
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "l.jsonl")
            open(p, "w").write("\n".join(json.dumps(r) for r in rows) + "\n{bad json\n")
            c = R.summarize(p)["m"]
        self.assertEqual((c["windows"], c["unavailable"], c["candidate_only"], c["live_only"]), (3, 1, 1, 1))
        self.assertEqual(R.feature_breakdown(c), [("write_ext_diversity", 1)])
        self.assertEqual(list(R.hourly(c).values()), [(1, 2)])


if __name__ == "__main__":
    unittest.main()
