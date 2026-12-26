import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import yaml
import check_recovery_map as C

G = {"role": "r", "holds": "h", "backup_today": "b", "rebuild_from": "x", "loss_effect": "l", "rpo": "unmeasured", "rto": "unmeasured"}


class T(unittest.TestCase):
    def test_real_map_covers_real_catalog(self):
        r = lambda n: yaml.safe_load(open(os.path.join(C.ROOT, "docs/production_readiness", n)))
        self.assertEqual(C.check(r("data_catalog.yml"), r("recovery_map.yml")), [])

    def test_missing_group_and_published_numbers_are_errors(self):
        cat = {"stores": {"postgres": {}, "clickhouse": {}}}
        errs = C.check(cat, {"order": ["a"], "groups": {"postgres": dict(G, rpo="5 minutes")}})
        self.assertTrue(any("clickhouse" in e for e in errs))
        self.assertTrue(any("rpo" in e and "5 minutes" in e for e in errs))

    def test_missing_field_and_order(self):
        errs = C.check({"stores": {"p": {}}}, {"groups": {"p": {"role": "r"}}})
        self.assertTrue(any("missing backup_today" in e for e in errs))
        self.assertTrue(any("no recovery order" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
