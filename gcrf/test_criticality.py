"""WI-GC-06: unknown criticality or dependencies means a human decides. No database. Run: PYTHONPATH=. python3 gcrf/test_criticality.py"""
import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from gcrf import criticality as k  # noqa: E402

GOOD = {"owner": "ops@x", "criticality_score": 20, "blast_radius": 2, "dependencies_known": True}


class Catalog(unittest.TestCase):
    def cat(self, d):
        fd, p = tempfile.mkstemp(suffix=".json")
        with os.fdopen(fd, "w") as f:
            f.write(d if isinstance(d, str) else json.dumps(d))
        os.environ["GCRF_CRITICALITY_FILE"] = p

    def test_a_complete_entry_is_known(self):
        self.cat({"endpoint:t/e": GOOD})
        r = k.lookup("endpoint:t/e")
        self.assertFalse(r["unknown_dependencies"])
        self.assertEqual((r["criticality_score"], r["blast_radius_count"], r["owner"]), (20, 2, "ops@x"))

    def test_everything_else_is_unknown(self):
        os.environ["GCRF_CRITICALITY_FILE"] = "/nonexistent/x.json"
        self.assertTrue(k.lookup("endpoint:t/e")["unknown_dependencies"])           # no file
        self.cat("{bad json")
        self.assertTrue(k.lookup("endpoint:t/e")["unknown_dependencies"])           # unreadable
        self.cat({"endpoint:t/e": GOOD})
        self.assertTrue(k.lookup("endpoint:t/other")["unknown_dependencies"])       # not listed
        for bad in ({"owner": ""}, {"owner": "  "}, {"criticality_score": 101}, {"criticality_score": True}, {"blast_radius": 0},
                    {"dependencies_known": False}, {"dependencies_known": "yes"}):
            self.cat({"endpoint:t/e": dict(GOOD, **bad)})
            r = k.lookup("endpoint:t/e")
            self.assertTrue(r["unknown_dependencies"], bad)
            self.assertEqual(r["criticality_score"], 100, bad)
        self.cat({"endpoint:t/e": {k_: v for k_, v in GOOD.items() if k_ != "owner"}})
        self.assertTrue(k.lookup("endpoint:t/e")["unknown_dependencies"])           # owner missing

    def test_adapters_use_the_catalog(self):
        from gcrf.adapters import ConsumerLagAdapter
        os.environ["GCRF_CRITICALITY_FILE"] = "/nonexistent/x.json"
        a = ConsumerLagAdapter(probe=None, group="g", topic="t")
        self.assertTrue(a.impact("consumer:g:t")["unknown_dependencies"])
        self.cat({"consumer:g:t": GOOD})
        self.assertFalse(a.impact("consumer:g:t")["unknown_dependencies"])


if __name__ == "__main__":
    unittest.main()
