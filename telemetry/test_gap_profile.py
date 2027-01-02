import random, unittest

from telemetry import loss as L

T1 = 1_798_640_308.0              # a run starts (epoch seconds); its first sequence is T1 in microseconds
F1 = int(T1 * 1e6)


def run_of(first_seq, t0, n, rate=1000.0):
    """n consecutive sequence numbers received one per 1/rate seconds."""
    return [(first_seq + i, t0 + i / rate) for i in range(n)]


class Restart(unittest.TestCase):
    def test_linux_like_one_restart_jump_and_otherwise_complete(self):
        first = run_of(F1, T1, 1000)
        t2 = T1 + 84.0                                   # agent reopened its outbox 84 s later: sequence restarts at the time in microseconds
        second = run_of(int(t2 * 1e6), t2, 1000)
        p = L.gap_profile(first + second)
        self.assertEqual((p["rows"], p["holes"], p["restart_jumps"], p["unexplained_holes"], p["unexplained_missing"]), (2000, 1, 1, 0, 0))
        self.assertEqual(p["missing_in_restart_jumps"], int(t2 * 1e6) - (F1 + 999) - 1)
        self.assertEqual(p["missing_total"], p["missing_in_restart_jumps"] + p["unexplained_missing"])

    def test_windows_like_small_scattered_holes_are_unexplained_even_late_in_the_run(self):
        late = T1 + 3 * 86400                            # three days later the sequence (one per event) lags the clock by days
        pts = [(F1 + i + i // 12, late + i) for i in range(1200)]   # one number missing after every 12
        p = L.gap_profile(pts)
        self.assertEqual((p["restart_jumps"], p["unexplained_holes"]), (0, p["holes"]))
        self.assertGreater(p["holes"], 90)
        self.assertEqual(p["largest_unexplained"], 1)

    def test_big_hole_whose_time_does_not_match_is_unexplained_not_a_restart(self):
        a = run_of(F1, T1, 10)
        b = run_of(F1 + 10 + 5_000_000, T1 + 1000, 10)  # 5M numbers missing, but the row after it is not at "sequence = time"
        p = L.gap_profile(a + b)
        self.assertEqual((p["restart_jumps"], p["unexplained_holes"], p["unexplained_missing"], p["largest_unexplained"]), (0, 1, 5_000_000, 5_000_000))


class Boundaries(unittest.TestCase):
    def pair(self, hole, dt):
        return [(1000, 5.0), (1000 + hole + 1, (1000 + hole + 1) / 1e6 + dt)]

    def test_min_restart_jump_is_inclusive(self):
        self.assertEqual(L.gap_profile(self.pair(100_000, 0.0))["restart_jumps"], 1)
        self.assertEqual(L.gap_profile(self.pair(99_999, 0.0))["restart_jumps"], 0)
        self.assertEqual(L.gap_profile(self.pair(99_999, 0.0), min_restart_jump=99_999)["restart_jumps"], 1)

    def test_time_tolerance_is_inclusive(self):
        self.assertEqual(L.gap_profile(self.pair(200_000, 120.0))["restart_jumps"], 1)
        self.assertEqual(L.gap_profile(self.pair(200_000, -120.0))["restart_jumps"], 1)
        self.assertEqual(L.gap_profile(self.pair(200_000, 121.0))["restart_jumps"], 0)
        self.assertEqual(L.gap_profile(self.pair(200_000, 121.0), floor_tolerance_s=121.0)["restart_jumps"], 1)

    def test_no_received_time_means_unexplained(self):
        for t in (None, True, "5"):
            p = L.gap_profile([(1000, 5.0), (300_000, t)])
            self.assertEqual((p["restart_jumps"], p["unexplained_holes"]), (0, 1), repr(t))

    def test_largest_unexplained_is_the_maximum_not_the_last(self):
        p = L.gap_profile([(1, None), (1001, None), (1003, None)])      # holes of 999 then 1
        self.assertEqual((p["unexplained_holes"], p["largest_unexplained"], p["unexplained_missing"]), (2, 999, 1000))

    def test_hole_of_exactly_one_missing_number(self):
        p = L.gap_profile([(1, 1.0), (3, 1.0)])
        self.assertEqual((p["holes"], p["missing_total"], p["unexplained_missing"], p["largest_unexplained"]), (1, 1, 1, 1))


class Basics(unittest.TestCase):
    def test_duplicates_are_counted_not_holes(self):
        p = L.gap_profile([(5, 1.0), (5, 1.0), (6, 1.0), (6, 1.0), (6, 1.0)])
        self.assertEqual((p["duplicates"], p["holes"], p["missing_total"]), (3, 0, 0))

    def test_empty_and_single(self):
        for pts in ([], [(7, 1.0)]):
            p = L.gap_profile(pts)
            self.assertEqual((p["holes"], p["missing_total"], p["restart_jumps"], p["unexplained_holes"]), (0, 0, 0, 0))
        self.assertEqual(L.gap_profile([(7, 1.0)])["rows"], 1)

    def test_order_does_not_matter_and_matches_sequence_gaps(self):
        rnd = random.Random(11)  # nosec B311
        seq = sorted(rnd.sample(range(1, 400), 150))
        pts = [(s, float(s)) for s in seq]
        shuffled = pts[:]
        rnd.shuffle(shuffled)
        a, b = L.gap_profile(pts), L.gap_profile(shuffled)
        self.assertEqual(a, b)
        self.assertEqual(a["missing_total"], L.sequence_gaps(seq)[1])
        self.assertEqual(a["missing_total"], a["missing_in_restart_jumps"] + a["unexplained_missing"])
        self.assertEqual(a["holes"], a["restart_jumps"] + a["unexplained_holes"])

    def test_policy_is_validated(self):
        for kw in (dict(min_restart_jump=0), dict(min_restart_jump=-5), dict(floor_tolerance_s=-1.0)):
            with self.assertRaises(ValueError):
                L.gap_profile([(1, 1.0)], **kw)

    def test_accepts_a_generator(self):
        self.assertEqual(L.gap_profile((s, 1.0) for s in (1, 2, 4))["missing_total"], 1)


if __name__ == "__main__":
    unittest.main()
