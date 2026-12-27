"""GIE-02: v2 extractor against Linux and Windows event shapes (names and fields per docs/production_readiness/EVENT_CONTRACT.md and the agents'
serializers; fixtures here are written from that contract, they are NOT live captures: BLOCKED until a lab capture is committed)."""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import features_v2 as V  # noqa: E402
import feature_record as FR  # noqa: E402

T0 = 1790000000.0


def win(extra=()):
    w = V.WindowV2("e", "windows", window_start=T0)
    for e in [{"type": "process_exec", "pid": 10, "ppid": 4, "comm": "cmd.exe", "path": "C:/Windows/System32/cmd.exe"},
              {"type": "process_exec", "pid": 11, "ppid": 10, "comm": "vssadmin.exe", "args": "delete shadows /all /quiet"},
              {"type": "net_connect", "pid": 10, "daddr": "198.51.100.7", "bytes_out": 3000},
              {"type": "file_write", "pid": 10, "path": "C:/Users/a/report.docx", "entropy": 7.5},
              {"type": "file_open", "pid": 10, "path": "C:/Users/a/x.txt"}, *extra]:
        w.add_event(e)
    return w


def lin():
    w = V.WindowV2("e", "linux", window_start=T0)
    for e in [{"type": "exec", "pid": 20, "ppid": 1, "comm": "curl", "path": "/usr/bin/curl"},
              {"type": "connect", "pid": 20, "daddr": "192.0.2.5"},
              {"type": "open", "pid": 20, "path": "/home/a/data.sql", "flags": 1},
              {"type": "open", "pid": 20, "path": "/home/a/read.txt", "flags": 0},
              {"type": "open", "pid": 20, "path": "/dev/urandom", "flags": 0},
              {"type": "auth_failure", "comm": "sshd"}, {"type": "setuid", "pid": 20}, {"type": "mmap_exec", "pid": 20},
              {"type": "mprotect", "pid": 20, "prot": 7}, {"type": "mprotect", "pid": 20, "prot": 3}]:
        w.add_event(e)
    return w


class Features(unittest.TestCase):
    def test_windows_unavailable_sources_are_unobserved_not_zero(self):
        v, o, q = win().compute()
        for n in ("auth_failure_rate", "privilege_escalation_ct", "mmap_exec_rate", "mprotect_exec_rate", "entropy_read_rate"):
            self.assertFalse(o[n], n)
        self.assertTrue(o["proc_spawn_rate"] and o["network_conn_rate"] and o["file_write_rate"])
        self.assertEqual(q, ())

    def test_bytes_are_real_or_unobserved(self):
        v, o, _ = win().compute()
        self.assertTrue(o["network_bytes_out"]); self.assertEqual(v["network_bytes_out"], 3000 / (15 / 60))
        v2, o2, _ = lin().compute()
        self.assertFalse(o2["network_bytes_out"])                       # no byte counter in the event: NOT connects x 1500

    def test_entropy_is_a_measured_mean_or_unobserved(self):
        v, o, _ = win().compute()
        self.assertTrue(o["file_entropy_mean"]); self.assertEqual(v["file_entropy_mean"], 7.5)
        self.assertFalse(lin().compute()[1]["file_entropy_mean"])

    def test_writes_do_not_include_lolbin_launches_or_entropy_reads(self):
        v, o, _ = lin().compute()
        self.assertEqual(v["file_write_rate"], 1 / (15 / 60))            # one open with a write flag; the read, urandom and curl exec are not writes
        self.assertEqual(v["entropy_read_rate"], 1 / (15 / 3600))

    def test_windows_lolbin_is_found_by_program_name_when_path_holds_the_command_line(self):
        # Since the agent sends the command line in path/file, those fields no longer name the program: comm does (lab capture 2).
        w = V.WindowV2("e", "windows", window_start=T0)
        w.add_event({"type": "process_exec", "pid": 1, "ppid": 4, "comm": "powershell.exe", "file": "-NoProfile -Command x"})
        v, _, _ = w.compute()
        self.assertGreater(v["lolbin_access_ct"], 0)
        w2 = V.WindowV2("e", "windows", window_start=T0)
        w2.add_event({"type": "process_exec", "pid": 2, "ppid": 4, "comm": "notepad.exe", "file": "C:/a.txt"})
        v2, _, _ = w2.compute()
        self.assertEqual(v2["lolbin_access_ct"], 0)

    def test_windows_shadow_delete_is_found_by_name_and_arguments(self):
        self.assertEqual(win().compute()[0]["shadow_delete_ct"], 1.0)
        for comm, args in (("vssadmin.exe", "list shadows"), ("wmic.exe", "process list"), ("bcdedit.exe", "/enum"), ("VSSADMIN.EXE", "Delete Shadows")):
            self.assertEqual(V.shadow_delete(comm, args), comm.lower().startswith("vss") and "delete" in args.lower(), (comm, args))
        self.assertTrue(V.shadow_delete("wmic", "shadowcopy delete")); self.assertTrue(V.shadow_delete("bcdedit.exe", "/set {default} recoveryenabled No"))

    def test_mprotect_counts_only_executable_and_only_when_provable(self):
        v, o, _ = lin().compute()
        self.assertTrue(o["mprotect_exec_rate"]); self.assertEqual(v["mprotect_exec_rate"], 1 / (15 / 3600))
        w = V.WindowV2("e", "linux", window_start=T0); w.add_event({"type": "mprotect", "pid": 1})
        self.assertFalse(w.compute()[1]["mprotect_exec_rate"])             # event does not say what protection: cannot count it

    def test_unknown_platform_observes_nothing_and_is_flagged(self):
        w = V.WindowV2("e", "", window_start=T0); w.add_event({"type": "exec", "pid": 1, "ppid": 2})
        v, o, q = w.compute()
        self.assertFalse(any(o.values())); self.assertIn("unknown_platform", q); self.assertFalse(w.usable_for_training())

    def test_unmapped_names_are_counted_not_guessed(self):
        w = win([{"type": "thread_inject"}, {"type": "something_new"}])
        self.assertEqual(w.unmapped, 2)


class Quality(unittest.TestCase):
    def test_telemetry_loss_degrades_the_window_and_unobserves_counts(self):
        w = win([{"type": "telemetry_loss", "lane": "critical"}])
        v, o, q = w.compute()
        self.assertIn("telemetry_loss", q); self.assertFalse(w.usable_for_training())
        self.assertFalse(o["proc_spawn_rate"] or o["network_conn_rate"])   # a quiet-looking window that lost events is not 'quiet'

    def test_late_and_skewed_events_are_flagged(self):
        w = V.WindowV2("e", "linux", window_start=T0)
        w.add_event({"type": "exec", "pid": 1, "ppid": 2, "ts": T0 - 100}); w.add_event({"type": "exec", "pid": 3, "ppid": 2, "ts": T0 + 500})
        q = w.quality()
        self.assertIn("late_events", q); self.assertIn("clock_skew", q)

    def test_nanosecond_timestamps_are_understood(self):
        w = V.WindowV2("e", "linux", window_start=T0); w.add_event({"type": "exec", "pid": 1, "ppid": 2, "ts": int(T0 * 1e9)})
        self.assertEqual(w.quality(), ())


class RecordV2(unittest.TestCase):
    def test_v2_round_trips_with_mask_and_quality(self):
        w = win([{"type": "telemetry_loss"}]); v, o, q = w.compute()
        d = FR.writer_record_v2(v, o, T0, "observed", q)
        r = FR.import_record(d)
        self.assertEqual(r.feature_schema_id, "ghost.behaviour.v2"); self.assertEqual(r.quality, ("telemetry_loss",))
        self.assertEqual(dict(zip(FR.NAMES_V2, r.observed)), o); self.assertEqual(FR.import_record(r.to_json()), r)
        self.assertEqual(len(r.values), 16)

    def test_v1_and_v2_are_not_interchangeable(self):
        d = FR.writer_record_v2(*win().compute()[:2], T0)
        with self.assertRaises(FR.Rejected):
            FR.import_record({**d, "feature_schema_id": "ghost.behaviour.v1"})          # same vector, wrong schema id: order hash differs


class NetGapV3(unittest.TestCase):
    def window(self, times, **kw):
        w = V.WindowV3("e", "windows", window_start=T0)
        for x in times:
            w.add_event({"type": "net_connect", "pid": 1, "ts": int((T0 + x) * 1e9), "ts_agent": int((T0 + x) * 1e9), **kw})
        return w.compute()

    def test_regular_timer_is_low_and_bursty_is_high(self):
        v, o, _ = self.window([float(k) for k in range(10)])
        self.assertTrue(o["net_gap_cv"]); self.assertLess(v["net_gap_cv"], 1e-6)
        v, o, _ = self.window([0, 0.1, 0.2, 2.5, 2.6, 5.9, 6.0, 6.1, 9.0])
        self.assertTrue(o["net_gap_cv"]); self.assertGreater(v["net_gap_cv"], 0.8)

    def test_too_few_connections_or_no_agent_time_is_unobserved_not_zero(self):
        v, o, _ = self.window([0.0, 1.0, 2.0, 3.0])
        self.assertFalse(o["net_gap_cv"]); self.assertEqual(v["net_gap_cv"], 0.0)
        w = V.WindowV3("e", "windows", window_start=T0)
        for k in range(8):
            w.add_event({"type": "net_connect", "pid": 1})
        _, o, _ = w.compute()
        self.assertFalse(o["net_gap_cv"])

    def test_a_window_that_lost_events_never_claims_a_gap(self):
        w = V.WindowV3("e", "windows", window_start=T0)
        for k in range(8):
            w.add_event({"type": "net_connect", "pid": 1, "ts_agent": int((T0 + k) * 1e9)})
        w.add_event({"type": "telemetry_loss"})
        _, o, _ = w.compute()
        self.assertFalse(o["net_gap_cv"])

    def test_v3_record_roundtrips_and_v2_is_unchanged(self):
        v, o, q = self.window([float(k) for k in range(10)])
        r = FR.import_record(FR.writer_record_v3(v, o, T0, "observed", q, machine_id="m"))
        self.assertEqual(r.feature_schema_id, "ghost.behaviour.v3"); self.assertEqual(len(r.values), 17)
        self.assertEqual(FR.NAMES_V3[:16], FR.NAMES_V2)
        self.assertEqual(FR.import_record(r.to_json()), r)
class DestinationFromFile(unittest.TestCase):
    def test_windows_connect_destination_arrives_in_file(self):
        # Lab capture 3 (LC-13): the Windows agent sends the destination address as `path`; the platform stores it in `file`. It is the destination.
        w = V.WindowV2("e", "windows", window_start=T0)
        for a in ("10.0.0.1", "10.0.0.2", "10.0.0.2", "127.0.0.1"):
            w.add_event({"type": "net_connect", "pid": 1, "file": a, "ts": T0})
        v, o, _ = w.compute()
        self.assertTrue(o["network_dst_diversity"])
        self.assertEqual(v["network_dst_diversity"], 3 / (15.0 / 3600.0))      # three distinct destinations, per hour

    def test_daddr_and_path_still_win_and_no_address_is_zero(self):
        w = V.WindowV2("e", "linux", window_start=T0)
        w.add_event({"type": "connect", "daddr": "1.1.1.1", "file": "ignored"}); w.add_event({"type": "connect"})
        v, _, _ = w.compute()
        self.assertEqual(v["network_dst_diversity"], 1 / (15.0 / 3600.0))


if __name__ == "__main__":
    unittest.main()
