import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import metering as M


class T(unittest.TestCase):
    U = {"events_by_machine": {"m1": 600_000, "m2": 300_000, "ghost": 100_000},
         "bytes_by_machine": {"m1": 3_000_000_000, "m2": 1_000_000_000, "ghost": 500_000_000},
         "registry": {"m1": "ta", "m2": "tb"}}

    def test_totals_reconcile_and_unknown_machines_are_visible_not_dropped(self):
        r = M.report(self.U, {"per_million_events": 10, "per_gb_month": 2, "currency": "INR"})
        self.assertTrue(r["ok"])
        t = {x["tenant"]: x for x in r["tenants"]}
        self.assertEqual(t[M.UNATTRIBUTED]["events"], 100_000)
        self.assertEqual(sum(x["events"] for x in r["tenants"]), 1_000_000)
        self.assertEqual(t["ta"]["est_cost"], round(0.6 * 10 + 3 * 2, 2))

    def test_a_mismatch_is_reported_not_hidden(self):
        self.assertFalse(M.reconcile(1000, {"a": 900})["ok"])
        self.assertTrue(M.reconcile(1_000_000, {"a": 999_900}, 0.001)["ok"])
        self.assertTrue(M.reconcile(0, {})["ok"])

    def test_no_rates_means_no_invented_price(self):
        r = M.report(self.U, None)
        self.assertTrue(all(x["est_cost"] is None for x in r["tenants"]))

    def test_same_machine_id_cannot_be_counted_twice(self):
        u = dict(self.U, registry={"m1": "ta", "m2": "ta"})
        r = M.report(u, None)
        self.assertEqual(sum(x["events"] for x in r["tenants"]), 1_000_000)


if __name__ == "__main__":
    unittest.main()
