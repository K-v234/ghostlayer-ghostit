import unittest

import finding as F
from sensor_health import SensorHealth


def steady(sh, machine="m", start=0.0, n=80, step=10.0, events=100, lost=0):
    t = start
    for _ in range(n):
        sh.observe(machine, t, events, lost)
        t += step
    return t - step           # time of the last batch


class Silence(unittest.TestCase):
    def test_steady_host_has_no_finding(self):
        sh = SensorHealth()
        last = steady(sh)
        self.assertEqual(sh.evaluate(last + 5), [])

    def test_silence_is_a_finding_that_names_the_machine_and_gap(self):
        sh = SensorHealth()
        last = steady(sh)
        out = sh.evaluate(last + 600)
        self.assertEqual([f.detector for f in out], ["sensor_silence"])
        f = out[0]
        self.assertEqual((f.entity_key, f.unit, f.flag), ("m", "silence_seconds", True))
        self.assertAlmostEqual(f.score, 600.0)
        self.assertEqual(f.evidence[0].kind, "sensor")
        self.assertEqual(f.context["quality"], "missing_not_zero")
        F.Finding.from_dict(f.to_dict())

    def test_short_pause_under_the_limit_is_not_silence(self):
        sh = SensorHealth()
        last = steady(sh)
        self.assertEqual(sh.evaluate(last + 100), [])         # limit is max(120, 8*10)=120

    def test_too_little_history_is_not_judged(self):
        sh = SensorHealth()
        steady(sh, n=5)
        self.assertEqual(sh.evaluate(10_000), [])
        self.assertIsNone(sh.typical_gap("m"))

    def test_maintenance_host_is_skipped(self):
        sh = SensorHealth(maintenance=["m"])
        last = steady(sh)
        self.assertEqual(sh.evaluate(last + 5000), [])

    def test_machines_are_independent(self):
        sh = SensorHealth()
        steady(sh, "a")
        last_b = steady(sh, "b", start=500)
        out = sh.evaluate(last_b + 5)          # a stopped long before b's last batch
        self.assertEqual([f.entity_key for f in out], ["a"])


class Rate(unittest.TestCase):
    def build(self, quiet_events):
        sh = SensorHealth()
        t = 0.0
        for i in range(40 * 6):                 # 40 minutes steady
            sh.observe("m", t, 100)
            t += 10
        for i in range(6 * 6):                  # then 6 minutes of low volume, still reporting
            sh.observe("m", t, quiet_events)
            t += 10
        return sh, t

    def test_collapse_to_a_trickle_is_flagged(self):
        sh, t = self.build(1)
        out = sh.evaluate(t + 1)
        self.assertEqual([f.detector for f in out], ["sensor_rate_collapse"])
        self.assertLess(out[0].score, 0.2)

    def test_normal_variation_is_not_flagged(self):
        sh, t = self.build(70)
        self.assertEqual(sh.evaluate(t + 1), [])

    def test_a_gap_of_empty_buckets_counts_as_zero_events(self):
        sh = SensorHealth(silence_floor_s=100000)       # isolate the rate check from the silence check
        t = 0.0
        for _ in range(40 * 6):
            sh.observe("m", t, 100)
            t += 10
        out = sh.evaluate(t + 400)                       # nothing for ~7 buckets
        self.assertEqual([f.detector for f in out], ["sensor_rate_collapse"])


class Loss(unittest.TestCase):
    def test_reported_loss_over_limit_is_flagged(self):
        sh = SensorHealth()
        last = steady(sh, n=80, events=100, lost=0)
        t = last
        for _ in range(30):
            t += 10
            sh.observe("m", t, 100, lost=20)
        out = sh.evaluate(t + 1)
        self.assertIn("sensor_loss", [f.detector for f in out])
        loss = [f for f in out if f.detector == "sensor_loss"][0]
        self.assertGreater(loss.score, 0.01)
        self.assertEqual(loss.evidence[0].detail["lost"] > 0, True)

    def test_zero_reported_loss_is_not_a_finding_and_small_samples_are_ignored(self):
        sh = SensorHealth()
        last = steady(sh, events=100, lost=0)
        self.assertEqual(sh.evaluate(last + 1), [])
        sh2 = SensorHealth()
        for i in range(30):
            sh2.observe("m", i * 10, 1, lost=1)
        self.assertEqual([f for f in sh2.evaluate(30 * 10 + 1) if f.detector == "sensor_loss"], [])

    def test_bad_input_is_ignored(self):
        sh = SensorHealth()
        sh.observe("m", float("nan"), 1)
        sh.observe("m", 1.0, -1)
        sh.observe("m", 1.0, 1, lost=-1)
        self.assertEqual(sh.m, {})


if __name__ == "__main__":
    unittest.main()
