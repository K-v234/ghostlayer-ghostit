import os, re, unittest

from telemetry import clock as C

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


class Source(unittest.TestCase):
    def test_kernel_linux_event_uses_sender_receive_time(self):
        r = C.event_time_source("linux", {"type": "open", "ts": 123456789, "pid": 5})
        self.assertEqual(r.source, C.ClockSource.SENDER_RECEIVE)
        self.assertIn("monotonic", r.note)

    def test_linux_log_derived_event_carries_producer_wall_time(self):
        """auth_failure and telemetry_loss are written with a wall-clock `timestamp` in seconds (auth_tail.rs, lossreport.rs)."""
        r = C.event_time_source("linux", {"type": "auth_failure", "timestamp": 1798000000.5})
        self.assertEqual((r.source, r.scale), (C.ClockSource.PRODUCER_WALL, "s"))

    def test_windows_collector_ts_counts_as_producer_wall_time(self):
        r = C.event_time_source("windows", {"type": "file_write", "ts": 1790000000123456789})
        self.assertEqual((r.source, r.scale), (C.ClockSource.PRODUCER_WALL, "ns"))
        self.assertIn("sidecar", r.note)

    def test_linux_ts_is_never_read_as_wall_time(self):
        """A huge Linux `ts` must not be mistaken for wall time just because it looks like nanoseconds."""
        r = C.event_time_source("linux", {"ts": 1790000000123456789})
        self.assertEqual(r.source, C.ClockSource.SENDER_RECEIVE)

    def test_timestamp_attribute_wins_over_windows_ts(self):
        r = C.event_time_source("windows", {"timestamp": 1798000000.0, "ts": 1790000000123456789})
        self.assertEqual((r.source, r.scale), (C.ClockSource.PRODUCER_WALL, "s"))

    def test_unusable_producer_values_fall_back_like_the_mapper(self):
        for bad in (0, -5, None, "1798000000", True, float("nan"), float("inf")):
            self.assertEqual(C.event_time_source("linux", {"timestamp": bad}).source, C.ClockSource.SENDER_RECEIVE, repr(bad))
            self.assertEqual(C.event_time_source("windows", {"ts": bad}).source, C.ClockSource.SENDER_RECEIVE, repr(bad))

    def test_unknown_platform_claims_nothing(self):
        r = C.event_time_source("plan9", {"timestamp": 1.0})
        self.assertEqual((r.source, r.scale), (C.ClockSource.UNKNOWN, None))

    def test_scale_boundaries_match_the_mapper(self):
        self.assertEqual(C.scale_of(1.0001e17), "ns")
        self.assertEqual(C.scale_of(1e17), "us")
        self.assertEqual(C.scale_of(1e14 + 1), "us")
        self.assertEqual(C.scale_of(1e14), "ms")
        self.assertEqual(C.scale_of(1e11 + 1), "ms")
        self.assertEqual(C.scale_of(1e11), "s")
        self.assertEqual(C.scale_of(1.79e9), "s")

    def test_scale_rule_is_the_one_in_the_mapper_source(self):
        """Read-only parse of mapper.rs to_ns: the thresholds and factors must be the ones used here."""
        body = _read("agent/sender/src/mapper.rs").split("fn to_ns", 1)[1].split("pub fn is_critical", 1)[0]
        self.assertEqual(re.findall(r"x > (1e\d+)", body), ["1e17", "1e14", "1e11"])
        self.assertIn("x * 1e3", body)
        self.assertIn("x * 1e6", body)
        self.assertIn("x * 1e9", body)

    def test_mapper_really_falls_back_to_the_record_time(self):
        src = _read("agent/sender/src/mapper.rs").split("pub fn map_event", 1)[1][:600]
        self.assertIn('.get("timestamp")', src)
        self.assertIn("filter(|t| *t > 0)", src)
        self.assertIn("unwrap_or(rec.time_ns)", src)

    def test_windows_sidecar_renames_ts_to_timestamp(self):
        src = _read("agent/winsidecar/src/lib.rs")
        self.assertIn('m.remove("ts")', src)
        self.assertIn('m.insert("timestamp".into(), ts)', src)


if __name__ == "__main__":
    unittest.main()
