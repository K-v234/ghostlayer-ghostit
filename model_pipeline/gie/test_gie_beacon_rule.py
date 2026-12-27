import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from model_pipeline.gie import beacon_rule as R

T0 = 1790000000.0


def ev(t, dst, host="h", **kw):
    e = {"type": "net_connect", "machine_id": host, "file": dst, "ts": str(int((T0 + t) * 1e9)), "wall": int(T0 + t)}
    e.update(kw)
    return e


class T(unittest.TestCase):
    def test_regular_calls_to_one_address_are_flagged(self):
        s = R.segments([k * 5.0 for k in range(14)])
        self.assertEqual(len(s), 1); self.assertEqual(s[0][2], 14); self.assertAlmostEqual(s[0][3], 5.0); self.assertLess(s[0][4], 1e-9)

    def test_jitter_is_tolerated_but_bursty_traffic_is_not(self):
        jitter = [0.0, 5.4, 10.1, 15.9, 20.3, 25.8, 30.2, 35.5, 40.9, 45.1]
        self.assertEqual(len(R.segments(jitter + [x + 45 for x in jitter])), 1)
        bursty = [0, 0.7, 1.2, 9.0, 9.4, 21.0, 21.5, 22.0, 27.0, 28.0]
        self.assertEqual(R.segments(bursty), [])

    def test_too_few_connections_or_long_silences_break_a_segment(self):
        self.assertEqual(R.segments([k * 5.0 for k in range(7)]), [])
        self.assertEqual(R.segments([k * 60.0 for k in range(20)]), [])           # gaps above 30 s never join

    def test_a_connect_and_its_accept_count_once(self):
        two = sorted([k * 5.0 for k in range(14)] + [k * 5.0 + 0.1 for k in range(14)])
        s = R.segments(two)
        self.assertEqual(s[0][2], 14)

    def test_loopback_and_empty_destinations_are_ignored(self):
        evs = [ev(k * 5.0, "127.0.0.1") for k in range(12)] + [ev(k * 5.0, "") for k in range(12)]
        self.assertEqual(R.flagged_segments(evs), {})
        evs = [ev(k * 5.0, "10.1.2.3") for k in range(14)]
        self.assertEqual(list(R.flagged_segments(evs)), [("h", "10.1.2.3")])

    def test_evaluate_counts_flagged_runs_per_scenario(self):
        d = tempfile.mkdtemp(); ep, cp = os.path.join(d, "e.jsonl"), os.path.join(d, "c.jsonl")
        evs = [ev(100 + k * 5.0, "10.1.2.3") for k in range(14)] + [ev(400 + t, "10.9.9.9") for t in (0, 0.6, 1.1, 8, 8.7, 20, 20.9, 21.7, 33, 35, 36.4, 52, 53.2, 53.9)]
        with open(ep, "w") as f:
            f.write("\n".join(json.dumps(e) for e in evs))
        cap = [dict(kind="run_start", t=T0 + 90, run_id="a", scenario_id="sim_beacon_slow", host="h"), dict(kind="run_end", t=T0 + 190, run_id="a", scenario_id="sim_beacon_slow", host="h"),
               dict(kind="run_start", t=T0 + 390, run_id="b", scenario_id="benign_browse", host="h"), dict(kind="run_end", t=T0 + 480, run_id="b", scenario_id="benign_browse", host="h")]
        with open(cp, "w") as f:
            f.write("\n".join(json.dumps(c) for c in cap))
        out = R.evaluate(ep, cp)
        self.assertIn("sim_beacon_slow | 1/1", out); self.assertIn("benign_browse | 0/1", out)

    def test_without_declared_runs_it_lists_segments_and_limits_can_be_changed(self):
        d = tempfile.mkdtemp(); ep = os.path.join(d, "e.jsonl")
        evs = [ev(k * 40.0, "10.1.2.3") for k in range(12)]                    # a slow beacon: 40 s apart
        with open(ep, "w") as f:
            f.write("\n".join(json.dumps(e) for e in evs))
        self.assertIn("total (whole capture, inside or outside declared runs): 0", R.evaluate(ep, None, None, True))
        out = R.evaluate(ep, None, None, True, max_gap=60.0)
        self.assertIn("10.1.2.x", out); self.assertIn("40.0", out)

    def test_fast_bursts_and_short_bursts_are_not_beacons(self):
        self.assertEqual(R.segments([k * 0.6 for k in range(60)]), [])          # a page load: 0.6 s apart
        self.assertEqual(R.segments([k * 5.0 for k in range(10)]), [])          # regular but only 45 s long
        self.assertEqual(len(R.segments([k * 5.0 for k in range(14)])), 1)      # 65 s long: flagged


if __name__ == "__main__":
    unittest.main()
