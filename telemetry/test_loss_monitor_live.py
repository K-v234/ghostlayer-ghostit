import os, re, tempfile, unittest

from telemetry import loss_monitor_live as LM
from observability.exporter import exporter as X

NOW = 1_800_000_000.0


def loss_row(m, txt="new: ring_critical=0 ring_standard=12 channel_standard=3 critical_waits=5 in 30s | totals: ring_critical=0 ring_standard=20 channel_standard=3 critical_waits=5"):
    return {"machine_id": m, "customer_id": "c", "boot_id": "b", "type": "telemetry_loss", "args": txt, "received_epoch": NOW - 10}


def last_row(m, age=5):
    return {"kind": "last", "machine_id": m, "customer_id": "c", "last_epoch": NOW - age}


def fetcher(loss, last):
    def f(sql):
        if sql == LM.LOSS_SQL:
            return loss
        if sql == LM.LAST_SQL:
            return last
        raise AssertionError(sql)
    return f


class Live(unittest.TestCase):
    def test_loss_and_alive_and_silent_endpoints(self):
        t = LM.run_once(fetcher([loss_row("vm-test")], [last_row("vm-test"), last_row("ok-ep"), last_row("dead-ep", 99999)]), NOW)
        self.assertIn("ghost_telemetry_monitor_ok 1", t)
        self.assertIn('ghost_telemetry_status{machine_id="vm-test",platform="linux",status="LOSS_REPORTED"} 1', t)
        self.assertIn('ghost_telemetry_status{machine_id="ok-ep",platform="unknown",status="NO_LOSS_REPORTED_WHILE_ALIVE"} 1', t)
        self.assertIn('ghost_telemetry_status{machine_id="dead-ep",platform="unknown",status="UNKNOWN"} 1', t)
        self.assertIn("ghost_telemetry_monitor_run_timestamp_seconds 1800000000", t)

    def test_a_failed_read_is_published_as_not_ok_with_no_endpoint_series(self):
        def boom(sql):
            raise RuntimeError("clickhouse down")
        t = LM.run_once(boom, NOW)
        self.assertIn("ghost_telemetry_monitor_ok 0", t)
        self.assertNotRegex(t, r"(?m)^ghost_telemetry_status\{")
        self.assertNotIn("ghost_telemetry_monitor_ok 1", t)

    def test_empty_store_is_ok_but_has_no_endpoints_not_a_clean_fleet(self):
        t = LM.run_once(fetcher([], []), NOW)
        self.assertIn("ghost_telemetry_monitor_ok 1", t)
        self.assertNotRegex(t, r"(?m)^ghost_telemetry_status\{")

    def test_worst_endpoints_are_kept_and_the_rest_counted(self):
        last = [last_row("e%03d" % i) for i in range(10)] + [last_row("lossy")]
        t = LM.run_once(fetcher([loss_row("lossy")], last), NOW, max_endpoints=3)
        self.assertEqual(len(re.findall(r"^ghost_telemetry_reported_lost\{", t, re.M)), 3)
        self.assertIn('machine_id="lossy"', t)                      # severity first, so the lossy one survives the cut
        self.assertIn("ghost_telemetry_monitor_endpoints_omitted 8", t)

    def test_unreadable_report_is_counted_not_zero(self):
        t = LM.run_once(fetcher([loss_row("vm-test", "garbage text")], [last_row("vm-test")]), NOW)
        self.assertRegex(t, r'ghost_telemetry_unreadable_reports\{machine_id="vm-test"[^}]*\} [1-9]')

    def test_the_default_size_stays_within_the_exporter_read_limit(self):
        last = [last_row("endpoint-number-%04d" % i) for i in range(500)]
        t = LM.run_once(fetcher([loss_row("endpoint-number-0001")], last), NOW)
        self.assertLess(len(t.encode()), 65536)
        self.assertIn("ghost_telemetry_monitor_endpoints_omitted 440", t)

    def test_the_exporter_accepts_every_line(self):
        t = LM.run_once(fetcher([loss_row("vm-test")], [last_row("vm-test"), last_row("w1")]), NOW)
        for line in t.splitlines():
            self.assertTrue(X._META.fullmatch(line) or X._SAMPLE.fullmatch(line), line)

    def test_write_is_atomic_and_replaces(self):
        d = tempfile.mkdtemp(); p = os.path.join(d, LM.FILE_NAME)
        LM.write_atomic(p, "a 1\n"); LM.write_atomic(p, "b 2\n")
        self.assertEqual(open(p).read(), "b 2\n")
        self.assertEqual(os.listdir(d), [LM.FILE_NAME])

    def test_silence_limit_must_be_positive(self):
        t = LM.run_once(fetcher([], [last_row("x")]), NOW, silence_s=0)
        self.assertIn("ghost_telemetry_monitor_ok 0", t)

    def test_sql_is_read_only_and_matches_the_offline_query(self):
        for q in (LM.LOSS_SQL, LM.LAST_SQL):
            self.assertTrue(q.startswith("SELECT "))
            self.assertNotRegex(q.upper(), r"\b(INSERT|ALTER|DROP|DELETE|TRUNCATE|CREATE)\b")
        for col in ("machine_id", "customer_id", "boot_id", "args", "received_epoch"):
            self.assertIn(col, M_QUERY := LM.M.QUERY)
            self.assertIn(col, LM.LOSS_SQL)
        self.assertIn("last_epoch", LM.LAST_SQL)

    def test_deception_and_pipeline_rows_are_not_endpoint_telemetry(self):
        # a canary container id once showed up as an "unknown endpoint"; only agent telemetry counts as an endpoint
        self.assertIn("'detection'", LM.LAST_SQL)
        self.assertIn("'canary_hit'", LM.LAST_SQL)
        self.assertIn("NOT IN", LM.LAST_SQL)


if __name__ == "__main__":
    unittest.main()
