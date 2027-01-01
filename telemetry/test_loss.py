import unittest

from telemetry import loss as L

LIN = {"type": "telemetry_loss", "comm": "ghost-agent", "pid": 9, "uid": 0, "interval_s": 30,
       "ring_critical": 0, "ring_standard": 12, "channel_standard": 3, "critical_waits": 5,
       "ring_critical_total": 0, "ring_standard_total": 20, "channel_standard_total": 3, "critical_waits_total": 5}
WIN = {"type": "telemetry_loss", "agent": "windows-c9", "sensor": "etw", "events_lost": 4, "rt_buffers_lost": 0, "queue_dropped": 1, "interval_s": 60,
       "total_events_lost": 10, "total_rt_buffers_lost": 0, "total_queue_dropped": 1}
LIN_TEXT = {"type": "telemetry_loss", "cmdline": "new: ring_critical=0 ring_standard=12 channel_standard=3 critical_waits=5 in 30s | totals: ring_critical=0 ring_standard=20 channel_standard=3 critical_waits=5"}
WIN_TEXT = {"type": "telemetry_loss", "cmdline": "new: events_lost=4 rt_buffers_lost=0 queue_dropped=1 | totals: events_lost=10 rt_buffers_lost=0 queue_dropped=1"}


class Parse(unittest.TestCase):
    def test_linux_fields(self):
        r = L.parse(LIN, "linux")
        self.assertEqual(r.new, {"ring_critical": 0, "ring_standard": 12, "channel_standard": 3, "critical_waits": 5})
        self.assertEqual(r.totals["ring_standard"], 20)
        self.assertEqual((r.interval_s, r.source), (30, "fields"))

    def test_windows_fields(self):
        r = L.parse(WIN, "windows")
        self.assertEqual(r.new["events_lost"], 4)
        self.assertEqual(r.totals["events_lost"], 10)

    def test_text_fallback_when_only_cmdline_is_stored(self):
        r = L.parse(LIN_TEXT, "linux")
        self.assertEqual((r.source, r.new["ring_standard"], r.totals["ring_standard"], r.interval_s), ("cmdline_text", 12, 20, 30))
        w = L.parse(WIN_TEXT, "windows")
        self.assertEqual((w.source, w.new["events_lost"], w.totals["events_lost"], w.interval_s), ("cmdline_text", 4, 10, None))

    def test_unreadable_is_none_not_zero(self):
        self.assertIsNone(L.parse({"type": "telemetry_loss"}, "linux"))
        self.assertIsNone(L.parse(dict(LIN, ring_standard="x"), "linux"))
        self.assertIsNone(L.parse({"type": "telemetry_loss", "cmdline": "new: ring_critical=1"}, "linux"))
        self.assertIsNone(L.parse({"type": "telemetry_loss", "cmdline": "new: ring_critical=1 | totals: ring_critical=1"}, "linux"))
        self.assertIsNone(L.parse({"type": "write"}, "linux"))
        self.assertIsNone(L.parse(LIN, "bsd"))

    def test_missing_totals_are_none(self):
        d = dict(LIN); del d["ring_standard_total"]
        self.assertIsNone(L.parse(d, "linux").totals["ring_standard"])

    def test_bool_and_negative_not_trusted(self):
        self.assertIsNone(L.parse(dict(LIN, ring_standard=True), "linux"))
        self.assertIsNone(L.parse(dict(LIN, ring_standard=-1), "linux"))


class Ledger(unittest.TestCase):
    def test_sums_loss_and_keeps_pressure_separate(self):
        g = L.Ledger("linux")
        g.add(L.parse(LIN, "linux"))
        g.add(L.parse(dict(LIN, ring_standard=8, ring_standard_total=28, critical_waits=1, critical_waits_total=6, channel_standard=0, channel_standard_total=3), "linux"))
        self.assertEqual(g.lost, {"ring_critical": 0, "ring_standard": 20, "channel_standard": 3})
        self.assertEqual(g.pressure, {"critical_waits": 6})
        self.assertEqual(g.total_lost, 23)
        self.assertEqual((g.reports, g.inconsistent_totals), (2, []))

    def test_falling_total_is_recorded(self):
        g = L.Ledger("linux")
        g.add(L.parse(LIN, "linux"))
        g.add(L.parse(dict(LIN, ring_standard_total=1), "linux"))
        self.assertEqual(g.inconsistent_totals, ["ring_standard"])

    def test_platform_mismatch_refused(self):
        with self.assertRaises(ValueError):
            L.Ledger("windows").add(L.parse(LIN, "linux"))

    def test_silence_is_unknown_not_clean(self):
        g = L.Ledger("windows")
        self.assertEqual(g.status(None, 120), "UNKNOWN")
        self.assertEqual(g.status(500, 120), "UNKNOWN")
        self.assertEqual(g.status(10, 120), "NO_LOSS_REPORTED_WHILE_ALIVE")
        g.add(L.parse(WIN, "windows"))
        self.assertEqual(g.status(None, 120), "LOSS_REPORTED")

    def test_pressure_alone_is_not_loss(self):
        g = L.Ledger("linux")
        g.add(L.parse(dict(LIN, ring_standard=0, channel_standard=0, ring_standard_total=0, channel_standard_total=0), "linux"))
        self.assertEqual(g.total_lost, 0)
        self.assertEqual(g.status(5, 60), "NO_LOSS_REPORTED_WHILE_ALIVE")


class Gaps(unittest.TestCase):
    def test_gaps_and_duplicates(self):
        self.assertEqual(L.sequence_gaps([]), (0, 0, 0))
        self.assertEqual(L.sequence_gaps([1, 2, 3]), (3, 0, 0))
        self.assertEqual(L.sequence_gaps([1, 2, 5, 5, 9]), (4, 5, 1))

    def test_identity_on_fixture(self):
        seq = [3, 4, 4, 7, 8, 12]
        distinct, missing, dup = L.sequence_gaps(seq)
        self.assertEqual(distinct + missing, max(seq) - min(seq) + 1)
        self.assertEqual(distinct + dup, len(seq))


if __name__ == "__main__":
    unittest.main()
