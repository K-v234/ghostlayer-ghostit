import random
import unittest

import finding as F
from baseline_guard import BaselineGuard


def feed(g, machine="m", n=300, step=100.0, start=0.0, mean=10.0, sd=1.0, seed=1, flagged=False, feat="writes"):
    r = random.Random(seed)
    t = start
    for _ in range(n):
        g.observe(machine, t, {feat: r.gauss(mean, sd), "conns": r.gauss(3, 0.5)}, flagged=flagged)
        t += step
    return t


class Probation(unittest.TestCase):
    def test_new_host_is_unknown_then_probation_then_trusted(self):
        g = BaselineGuard()
        self.assertEqual(g.state("m"), "unknown")
        feed(g, n=100)
        self.assertEqual(g.state("m"), "probation")           # too few windows
        self.assertEqual(g.drift("m", 1e6), [])               # nothing is judged
        feed(g, n=200, start=10_000, seed=2)
        self.assertEqual(g.state("m"), "trusted")

    def test_enough_windows_but_too_short_a_span_stays_probation(self):
        g = BaselineGuard()
        feed(g, n=500, step=1.0)                               # 500 s only
        self.assertEqual(g.state("m"), "probation")

    def test_unobserved_features_are_not_zero(self):
        g = BaselineGuard(min_windows=5, min_span_s=0)
        for i in range(10):
            g.observe("m", i, {"a": 5.0, "b": None, "c": float("nan")})
        self.assertEqual(g.state("m"), "trusted")
        self.assertEqual(set(g.h["m"].anchor), {"a"})
        self.assertFalse(g.observe("m", 99, {"b": None}))


class Poison(unittest.TestCase):
    def test_flagged_windows_never_enter_the_baseline(self):
        g = BaselineGuard()
        feed(g, n=300, seed=1)
        a0 = dict(g.h["m"].anchor)
        g2 = BaselineGuard()
        feed(g2, n=200, seed=1)
        feed(g2, n=100, start=30_000, mean=500.0, flagged=True, seed=3)   # attacker's loud windows, all flagged
        self.assertEqual(g2.h["m"].refused, 100)
        self.assertEqual(g2.state("m"), "probation")
        feed(g2, n=100, start=50_000, seed=1)
        self.assertAlmostEqual(g2.h["m"].anchor["writes"][0], a0["writes"][0], delta=0.5)

    def test_each_refresh_is_capped(self):
        g = BaselineGuard()
        feed(g, n=300)
        anchor_med, spread = g.h["m"].anchor["writes"]
        feed(g, n=60, start=100_000, mean=anchor_med + 20 * spread, seed=5)    # a big sustained shift that was never flagged
        moved = g.refresh("m")
        self.assertAlmostEqual(moved["writes"], 0.25 * spread, places=6)
        self.assertLessEqual(abs(g.h["m"].work["writes"][0] - anchor_med), 0.25 * spread + 1e-9)

    def test_slow_poisoning_adds_up_to_a_drift_finding_against_the_anchor(self):
        g = BaselineGuard()
        feed(g, n=300)
        am, sp = g.h["m"].anchor["writes"]
        t, seen = 200_000.0, []
        for step in range(1, 40):                              # attacker raises the level a little each round, never flagged
            t = feed(g, n=60, start=t, mean=am + 20 * sp, seed=step)
            g.refresh("m")
            if g.drift("m", t):
                seen.append(step)
                break
        self.assertTrue(seen, "slow poisoning was never reported")
        self.assertGreaterEqual(seen[0], 10)                   # needed several capped steps, so it was not instant
        f = g.drift("m", t)[0]
        self.assertEqual((f.unit, f.evidence[0].kind, f.evidence[0].name), ("baseline_shift_z", "baseline", "writes"))
        F.Finding.from_dict(f.to_dict())

    def test_no_drift_without_change(self):
        g = BaselineGuard()
        t = feed(g, n=300)
        for s in range(5):
            t = feed(g, n=60, start=t, seed=10 + s)
            g.refresh("m")
        self.assertEqual(g.drift("m", t), [])

    def test_reset_needs_a_named_approver_and_restarts_probation(self):
        g = BaselineGuard()
        feed(g, n=300)
        self.assertFalse(g.reset_anchor("m", ""))
        self.assertFalse(g.reset_anchor("m", None))
        self.assertFalse(g.reset_anchor("nope", "x"))
        self.assertEqual(g.state("m"), "trusted")
        self.assertTrue(g.reset_anchor("m", "operator-1"))
        self.assertEqual(g.state("m"), "probation")


if __name__ == "__main__":
    unittest.main()
