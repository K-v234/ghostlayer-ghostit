import json, os, re, unittest

from telemetry.availability import Availability as A, number_or_none
from telemetry.linux_adapter import adapt, PATH_TRUNCATION_AT
from telemetry import registry as R

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

WRITE = {"ts": 5_000_000_000, "pid": 4242, "ppid": 1, "uid": 1000, "gid": 1000, "comm": "tar", "event_type": "write", "priority": 1,
         "path": "/home/u/a.txt", "flags": 0, "score": 0, "start_time_ns": 123, "parent_start_time_ns": 0}


class Linux(unittest.TestCase):
    def test_normal_write(self):
        r = adapt(WRITE)
        self.assertEqual(r.canonical_type, "file_write")
        self.assertIs(r.get("pid").state, A.OBSERVED)
        self.assertEqual(r.get("path").value, "/home/u/a.txt")
        self.assertIs(r.get("monotonic_time_ns").state, A.OBSERVED)
        self.assertEqual(r.native_payload, WRITE)

    def test_zero_start_time_is_missing_not_a_start_time(self):
        r = adapt(WRITE)
        self.assertIs(r.get("parent_start_time_ns").state, A.MISSING)
        self.assertIsNone(number_or_none(r.get("parent_start_time_ns")))
        self.assertEqual(r.get("process_start_time_ns").value, 123)

    def test_root_uid_is_a_declared_zero(self):
        r = adapt(dict(WRITE, uid=0))
        self.assertIs(r.get("uid").state, A.OBSERVED_ZERO)
        self.assertEqual(number_or_none(r.get("uid")), 0)

    def test_absent_keys_are_missing_never_zero(self):
        r = adapt({"event_type": "unlink"})
        for n in ("pid", "ppid", "uid", "path", "comm", "monotonic_time_ns"):
            self.assertIs(r.get(n).state, A.MISSING, n)
            self.assertIsNone(number_or_none(r.get(n)))

    def test_bad_types_are_not_trusted(self):
        r = adapt(dict(WRITE, pid=True, ppid=-1, uid="0"))
        for n in ("pid", "ppid", "uid"):
            self.assertIs(r.get(n).state, A.MISSING, n)

    def test_path_at_kernel_limit_is_truncated(self):
        self.assertEqual(PATH_TRUNCATION_AT, 63)   # 64-byte kernel buffer minus the terminating NUL
        self.assertIs(adapt(dict(WRITE, path="a" * 63)).get("path").state, A.TRUNCATED)
        self.assertIs(adapt(dict(WRITE, path="a" * 62)).get("path").state, A.OBSERVED)

    def test_cmdline_states(self):
        self.assertIs(adapt({"event_type": "exec"}).get("cmdline").state, A.NOT_COLLECTED)
        self.assertIs(adapt({"event_type": "write"}).get("cmdline").state, A.UNSUPPORTED)
        self.assertEqual(adapt({"event_type": "exec", "cmdline": "-l"}).get("cmdline").value, "-l")

    def test_exe_and_user_and_wall_clock(self):
        r = adapt(WRITE)
        self.assertIs(r.get("exe_path").state, A.NOT_COLLECTED)
        self.assertIs(r.get("user").state, A.UNSUPPORTED)
        self.assertIs(r.get("event_time_ns").state, A.NOT_COLLECTED)
        self.assertEqual(adapt(dict(WRITE, exe="/bin/tar")).get("exe_path").value, "/bin/tar")

    def test_unmapped_type_keeps_native_name_and_extra_fields(self):
        r = adapt({"event_type": "entropy_read", "pid": 7, "entropy": 7.9, "coalesced": 3})
        self.assertEqual(r.canonical_type, "entropy_read")
        self.assertEqual(r.native_payload["entropy"], 7.9)      # not a canonical field, still recoverable
        self.assertEqual(r.native_payload["coalesced"], 3)

    def test_telemetry_loss_uses_type_key(self):
        r = adapt({"type": "telemetry_loss", "pid": 9, "uid": 0, "comm": "ghost-agent"})
        self.assertEqual(r.native_type, "telemetry_loss")
        self.assertIs(r.get("uid").state, A.OBSERVED_ZERO)

    def test_rejects_garbage(self):
        for bad in ({}, {"event_type": ""}, {"event_type": 5}):
            with self.assertRaises(ValueError):
                adapt(bad)
        with self.assertRaises(TypeError):
            adapt([1])

    def test_input_not_modified(self):
        before = json.dumps(WRITE, sort_keys=True)
        adapt(WRITE)
        self.assertEqual(json.dumps(WRITE, sort_keys=True), before)


class LinuxNetwork(unittest.TestCase):
    def test_ipv4_destination_parsed(self):
        r = adapt({"event_type": "connect", "pid": 1, "path": "10.0.0.5:443"})
        self.assertEqual((r.get("dst_addr").value, r.get("dst_port").value), ("10.0.0.5", 443))
        self.assertEqual(r.get("dst_addr").provenance, "adapter")

    def test_bad_destinations_are_missing(self):
        for p in ("/run/x.sock", "10.0.0.5", "300.1.1.1:80", "1.2.3.4:70000", "1.2.3.4:0"):
            r = adapt({"event_type": "tcp_connect", "pid": 1, "path": p})
            self.assertIs(r.get("dst_addr").state, A.MISSING, p)
            self.assertIs(r.get("dst_port").state, A.MISSING, p)

    def test_non_network_is_unsupported_even_with_a_matching_path(self):
        r = adapt({"event_type": "write", "pid": 1, "path": "10.0.0.5:443"})
        self.assertIs(r.get("dst_addr").state, A.UNSUPPORTED)


class Coverage(unittest.TestCase):
    def test_every_linux_kernel_event_type_is_registered_and_adaptable(self):
        src = open(os.path.join(ROOT, "agent/rust/src/events.rs"), encoding="utf-8").read()
        names = [n for n in re.findall(r'Self::\w+=>"([a-z_0-9]+)"', src) if n != "unknown"]
        self.assertGreaterEqual(len(names), 45)
        for n in names:
            e = R.BY_NATIVE.get(n)
            self.assertIsNotNone(e, n)
            self.assertIn("linux", e.platforms, n)
            self.assertEqual(adapt({"event_type": n}).native_type, n)

    def test_mapped_linux_types_get_the_sender_canonical_name(self):
        for n, c in (("exec", "process_exec"), ("exit", "process_exit"), ("tcp_connect", "net_connect"), ("connect", "net_connect"),
                     ("open", "file_open"), ("write", "file_write"), ("rename", "file_rename"), ("unlink", "file_delete")):
            self.assertEqual(adapt({"event_type": n}).canonical_type, c)


if __name__ == "__main__":
    unittest.main()
