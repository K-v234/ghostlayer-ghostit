import os, re, unittest

from telemetry.availability import Availability as A, number_or_none
from telemetry.windows_adapter import adapt, PATH_TRUNCATION_AT, COMM_TRUNCATION_AT
from telemetry import registry as R

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_read = lambda rel: open(os.path.join(ROOT, rel), encoding="utf-8").read()

WRITE = {"ts": 1_777_000_000_000_000_000, "pid": 4120, "ppid": 812, "tid": 77, "uid": 1001, "user": "alice", "type": "file_write", "priority": "medium",
         "integrity": 2, "layer": 2, "comm": "WINWORD.EXE", "path": "C:\\Users\\a\\x.docx", "agent": "windows-c9", "machine_id": "win-test-01"}
NET = {"ts": 1_777_000_000_000_000_000, "pid": 4120, "type": "net_connect", "comm": "curl.exe", "path": "203.0.113.9", "daddr": "203.0.113.9", "dport": 443}


class Windows(unittest.TestCase):
    def test_start_times_are_observed_when_sent(self):
        r = adapt(dict(WRITE, start_time_ns=1767000000000000000, parent_start_time_ns=1766999000000000000))
        self.assertIs(r.get("process_start_time_ns").state, A.OBSERVED)
        self.assertEqual(r.get("process_start_time_ns").value, 1767000000000000000)
        self.assertEqual(r.get("parent_start_time_ns").value, 1766999000000000000)

    def test_invalid_start_times_stay_unsupported(self):
        for bad in (0, -5, True, "17", 1.5, None):
            r = adapt(dict(WRITE, start_time_ns=bad, parent_start_time_ns=bad))
            self.assertIs(r.get("process_start_time_ns").state, A.UNSUPPORTED, bad)
            self.assertIs(r.get("parent_start_time_ns").state, A.UNSUPPORTED, bad)

    def test_normal_write(self):
        r = adapt(WRITE)
        self.assertEqual(r.canonical_type, "file_write")
        self.assertEqual(r.get("path").value, "C:\\Users\\a\\x.docx")
        self.assertEqual(r.get("user").value, "alice")
        self.assertIs(r.get("event_time_ns").state, A.OBSERVED)
        self.assertEqual(r.native_payload, WRITE)

    def test_zero_ids_are_missing_never_declared_zero(self):
        r = adapt(dict(WRITE, pid=0, ppid=0, uid=0))
        for n in ("pid", "ppid", "uid"):
            self.assertIs(r.get(n).state, A.MISSING, n)
            self.assertIsNone(number_or_none(r.get(n)))

    def test_unsupported_fields(self):
        r = adapt(WRITE)
        for n in ("process_start_time_ns", "parent_start_time_ns", "monotonic_time_ns", "exe_path"):
            self.assertIs(r.get(n).state, A.UNSUPPORTED, n)

    def test_missing_user_when_not_sent(self):
        d = dict(WRITE); del d["user"]
        self.assertIs(adapt(d).get("user").state, A.MISSING)

    def test_limits(self):
        self.assertEqual((PATH_TRUNCATION_AT, COMM_TRUNCATION_AT), (55, 15))
        self.assertIs(adapt(dict(WRITE, path="a" * 55)).get("path").state, A.TRUNCATED)
        self.assertIs(adapt(dict(WRITE, path="a" * 54)).get("path").state, A.OBSERVED)
        self.assertIs(adapt(dict(WRITE, comm="a" * 15)).get("comm").state, A.TRUNCATED)
        self.assertIs(adapt(dict(WRITE, comm="a" * 14)).get("comm").state, A.OBSERVED)

    def test_process_exec_path_slot_is_not_a_path(self):
        r = adapt({"type": "process_exec", "pid": 5, "comm": "cmd.exe", "path": "/c whoami", "cmdline": "/c whoami"})
        self.assertIs(r.get("path").state, A.MISSING)
        self.assertEqual(r.get("cmdline").value, "/c whoami")
        r2 = adapt({"type": "process_exec", "pid": 5, "comm": "cmd.exe", "path": ""})
        self.assertIs(r2.get("cmdline").state, A.NOT_COLLECTED)
        self.assertIs(adapt({"type": "process_exec", "cmdline": "a" * 55}).get("cmdline").state, A.TRUNCATED)

    def test_cmdline_unsupported_off_exec(self):
        self.assertIs(adapt(WRITE).get("cmdline").state, A.UNSUPPORTED)

    def test_network(self):
        r = adapt(NET)
        self.assertEqual((r.get("dst_addr").value, r.get("dst_port").value), ("203.0.113.9", 443))
        r = adapt({"type": "net_connect", "pid": 1})
        self.assertIs(r.get("dst_addr").state, A.MISSING)
        self.assertIs(r.get("dst_port").state, A.MISSING)
        self.assertIs(adapt(dict(NET, dport=0)).get("dst_port").state, A.MISSING)
        self.assertIs(adapt(dict(NET, dport=70000)).get("dst_port").state, A.MISSING)
        self.assertIs(adapt(WRITE).get("dst_addr").state, A.UNSUPPORTED)

    def test_rename_entropy_stays_native(self):
        r = adapt({"type": "file_rename", "pid": 3, "path": "a.txt", "entropy": 7.9})
        self.assertEqual(r.native_payload["entropy"], 7.9)

    def test_garbage(self):
        for bad in ({}, {"type": ""}, {"type": 3}):
            with self.assertRaises(ValueError):
                adapt(bad)
        with self.assertRaises(TypeError):
            adapt("x")


class Coverage(unittest.TestCase):
    def test_every_serialized_windows_type_is_registered(self):
        src = _read("windows-agent/src/event_serializer.cpp")
        names = re.findall(r'case GHOST_EVT_\w+:\s*return "([a-z_]+)";', src)
        self.assertEqual(len(names), 17)
        for n in names:
            e = R.BY_NATIVE.get(n)
            self.assertIsNotNone(e, n)
            self.assertIn("windows", e.platforms, n)
            self.assertEqual(adapt({"type": n}).native_type, n)

    def test_types_defined_but_serialised_as_unknown(self):
        """Finding, not a fix: these struct types exist in ghost_event.h but event_serializer.cpp has no name for them."""
        h = _read("windows-agent/src/ghost_event.h")
        ser = _read("windows-agent/src/event_serializer.cpp")
        defined = set(re.findall(r"#define (GHOST_EVT_\w+)\s+0x", h))
        serialised = set(re.findall(r"case (GHOST_EVT_\w+):", ser))
        self.assertEqual(sorted(defined - serialised),
                         ["GHOST_EVT_NET_ACCEPT", "GHOST_EVT_PIPE_CONNECT", "GHOST_EVT_PIPE_CREATE", "GHOST_EVT_REGISTRY_DELETE", "GHOST_EVT_REGISTRY_SET"])

    def test_loss_and_control_records_registered(self):
        for n in ("telemetry_loss", "coverage_report", "heartbeat"):
            self.assertIn("windows", R.BY_NATIVE[n].platforms)

    def test_mapped_windows_types(self):
        for n, c in (("process_exec", "process_exec"), ("process_exit", "process_exit"), ("net_connect", "net_connect"), ("file_open", "file_open"),
                     ("file_write", "file_write"), ("file_rename", "file_rename"), ("file_delete", "file_delete")):
            self.assertEqual(adapt({"type": n}).canonical_type, c)
        for n in ("memory_exec", "thread_inject", "token_elevate", "service_install", "scheduled_task"):
            self.assertEqual(adapt({"type": n}).canonical_type, n)   # no canonical type yet, passes through


if __name__ == "__main__":
    unittest.main()
