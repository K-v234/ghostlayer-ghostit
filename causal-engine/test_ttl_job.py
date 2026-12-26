import os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("PROVENANCE_DB_PATH", os.path.join(tempfile.mkdtemp(), "p.db"))
import store as S, ttl_job as J, risk, entity_key


class T(unittest.TestCase):
    def setUp(self):
        self.s = S.ProvenanceStore(os.path.join(tempfile.mkdtemp(), "p.db"))
        for i, ts in enumerate((100.0, 90 * 86400.0 + 100)):
            self.s.save_node(f"n{i}", "p", {}, ts)
            self.s.save_edge(f"n{i}", "x", "e", ts)

    def test_old_rows_go_new_stay_and_counts_are_returned(self):
        r = J.run(self.s, days=30, now=100 * 86400.0)
        self.assertEqual((r["nodes_deleted"], r["edges_deleted"]), (1, 1))
        self.assertEqual(self.s.stats(), {"nodes": 1, "edges": 1})

    def test_maybe_run_is_rate_limited_across_restarts_and_bad_ttl_is_refused(self):
        self.assertIsNotNone(J.maybe_run(self.s, 3600, now=1e9))
        self.assertIsNone(J.maybe_run(self.s, 3600, now=1e9 + 10))
        self.assertIsNotNone(J.maybe_run(self.s, 3600, now=1e9 + 4000))
        with self.assertRaises(ValueError):
            J.run(self.s, days=0)

    def test_risk_accepts_the_full_entity_key(self):
        import types
        seen = {}
        class C:
            def __init__(s): pass
            def contribute(s, c): seen["e"] = c.entity_id; return {}
        class CC:
            def __init__(s, e, p, r): s.entity_id = e
        m = types.ModuleType("cortex"); m.Cortex = C; m.CortexContribution = CC
        sys.modules["cortex"] = m
        risk.compute_risk("a:m:b:7:1", "p", "r"); self.assertEqual(seen["e"], "a:m:b:7:1")
        risk.compute_risk(7, "p", "r"); self.assertEqual(seen["e"], "pid:7")


if __name__ == "__main__":
    unittest.main()
