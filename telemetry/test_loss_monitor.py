import json, os, tempfile, unittest

from telemetry import loss_monitor as M

NOW = 1_800_000_000.0
LIN = "new: ring_critical=0 ring_standard=12 channel_standard=3 critical_waits=5 in 30s | totals: ring_critical=0 ring_standard=20 channel_standard=3 critical_waits=5"
LIN0 = "new: ring_critical=0 ring_standard=0 channel_standard=0 critical_waits=7 in 30s | totals: ring_critical=0 ring_standard=0 channel_standard=0 critical_waits=7"
WIN = "new: events_lost=4 rt_buffers_lost=0 queue_dropped=1 | totals: events_lost=10 rt_buffers_lost=0 queue_dropped=1"


def loss(m, text, boot="b1"):
    return {"machine_id": m, "type": "telemetry_loss", "args": text, "boot_id": boot, "received_epoch": NOW - 10}


def last(m, age):
    return {"kind": "last", "machine_id": m, "last_epoch": NOW - age}


class Status(unittest.TestCase):
    def test_reported_loss_is_summed_across_boots_and_pressure_is_not_loss(self):
        r = M.monitor([loss("vm", LIN, "b1"), loss("vm", LIN, "b2"), last("vm", 5)], NOW)["endpoints"]["vm"]
        self.assertEqual((r["status"], r["lost_total"], r["platform"], r["reports"]), ("LOSS_REPORTED", 30, "linux", 2))
        self.assertEqual(r["lost"], {"channel_standard": 6, "ring_critical": 0, "ring_standard": 24})
        self.assertEqual(r["pressure"], {"critical_waits": 10})

    def test_pressure_only_is_not_loss(self):
        r = M.monitor([loss("vm", LIN0), last("vm", 5)], NOW)["endpoints"]["vm"]
        self.assertEqual((r["status"], r["lost_total"], r["pressure"]), ("NO_LOSS_REPORTED_WHILE_ALIVE", 0, {"critical_waits": 7}))

    def test_windows_report(self):
        r = M.monitor([loss("win", WIN, ""), last("win", 1)], NOW)["endpoints"]["win"]
        self.assertEqual((r["status"], r["lost_total"], r["platform"]), ("LOSS_REPORTED", 5, "windows"))

    def test_silence_is_unknown_not_clean(self):
        self.assertEqual(M.monitor([last("a", 10_000)], NOW)["endpoints"]["a"]["status"], "UNKNOWN")
        self.assertEqual(M.monitor([loss("a", LIN0)], NOW)["endpoints"]["a"]["status"], "UNKNOWN")      # no last-seen row at all
        self.assertEqual(M.monitor([last("a", 100)], NOW)["endpoints"]["a"]["status"], "NO_LOSS_REPORTED_WHILE_ALIVE")

    def test_silence_boundary(self):
        self.assertEqual(M.monitor([last("a", 300)], NOW, 300)["endpoints"]["a"]["status"], "NO_LOSS_REPORTED_WHILE_ALIVE")
        self.assertEqual(M.monitor([last("a", 301)], NOW, 300)["endpoints"]["a"]["status"], "UNKNOWN")

    def test_loss_outranks_silence(self):
        self.assertEqual(M.monitor([loss("a", LIN), last("a", 99_999)], NOW)["endpoints"]["a"]["status"], "LOSS_REPORTED")

    def test_unreadable_reports_are_counted_never_zero(self):
        res = M.monitor([loss("a", "garbage"), loss("a", "new: ring_critical=1"), last("a", 1)], NOW)
        e = res["endpoints"]["a"]
        self.assertEqual((e["unreadable_reports"], e["lost_total"], e["status"]), (2, 0, "NO_LOSS_REPORTED_WHILE_ALIVE"))
        self.assertTrue(any(l.startswith("UNREADABLE a") for l in M.alerts(res)))
        self.assertEqual(M.exit_code(res), 2)

    def test_bad_rows_are_skipped_and_counted(self):
        res = M.monitor([{}, {"machine_id": ""}, {"machine_id": "a", "type": "write"}, {"kind": "last", "machine_id": "a", "last_epoch": "x"},
                         {"kind": "last", "machine_id": "a", "last_epoch": True}], NOW)
        self.assertEqual(res["rows_skipped"], 5)
        self.assertEqual(res["endpoints"], {})

    def test_falling_totals_are_recorded(self):
        low = "new: ring_critical=0 ring_standard=1 channel_standard=0 critical_waits=0 in 30s | totals: ring_critical=0 ring_standard=1 channel_standard=0 critical_waits=0"
        hi = "new: ring_critical=0 ring_standard=1 channel_standard=0 critical_waits=0 in 30s | totals: ring_critical=0 ring_standard=9 channel_standard=0 critical_waits=0"
        e = M.monitor([loss("a", hi), loss("a", low), last("a", 1)], NOW)["endpoints"]["a"]
        self.assertEqual(e["inconsistent_totals"], ["ring_standard"])

    def test_totals_are_checked_per_boot_not_across_boots(self):
        low = LIN.replace("ring_standard=20", "ring_standard=3")
        e = M.monitor([loss("a", LIN, "b1"), loss("a", low, "b2"), last("a", 1)], NOW)["endpoints"]["a"]
        self.assertEqual(e["inconsistent_totals"], [])

    def test_a_report_naming_both_platforms_is_unreadable_not_guessed(self):
        e = M.monitor([loss("a", LIN + " events_lost=1"), last("a", 1)], NOW)["endpoints"]["a"]
        self.assertEqual((e["unreadable_reports"], e["lost_total"], e["platform"]), (1, 0, None))

    def test_bad_policy(self):
        with self.assertRaises(ValueError):
            M.monitor([], NOW, 0)


class Outputs(unittest.TestCase):
    def test_exit_codes(self):
        self.assertEqual(M.exit_code(M.monitor([loss("a", LIN), last("a", 1)], NOW)), 1)
        self.assertEqual(M.exit_code(M.monitor([last("a", 99999)], NOW)), 2)
        self.assertEqual(M.exit_code(M.monitor([last("a", 1)], NOW)), 0)

    def test_prometheus_text(self):
        t = M.prometheus(M.monitor([loss('a"b', LIN), last('a"b', 1)], NOW))
        self.assertIn('ghost_telemetry_reported_lost{machine_id="a\\"b",platform="linux"} 15', t)
        self.assertIn('status="LOSS_REPORTED"} 1', t)
        self.assertIn('status="UNKNOWN"} 0', t)

    def test_cli_round_trip(self):
        d = tempfile.mkdtemp(); p = os.path.join(d, "r.jsonl"); prom = os.path.join(d, "m.prom")
        with open(p, "w") as fh:
            fh.write(json.dumps(loss("vm", LIN)) + "\n" + json.dumps(last("vm", 5)) + "\nnot json\n")
        self.assertEqual(M.main([p, "--now", str(NOW), "--prom", prom]), 1)
        self.assertIn("ghost_telemetry_reported_lost", open(prom).read())
        self.assertEqual(M.main(["--print-query"]), 0)
        self.assertEqual(M.main([]), 3)


if __name__ == "__main__":
    unittest.main()
