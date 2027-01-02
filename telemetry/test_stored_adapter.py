import copy, unittest

from telemetry import entity, linux_adapter as L, windows_adapter as W
from telemetry.availability import Availability as A, number_or_none
from telemetry.registry import FIELD_BY_NAME
from telemetry.stored_adapter import NotTelemetry, adapt_row, occurrences, platform_of

LIN = {"type": "exec", "pid": 4242, "ppid": 1, "uid": 1000, "gid": 1000, "comm": "bash", "file": "/bin/ls", "args": "ls -l", "ts": 5_000_000_000,
       "boot_id": "bootA", "monotonic_sequence": 77, "proc_start_ns": 123, "parent_start_ns": 9, "event_uuid": "u1", "coalesced": 1,
       "machine_id": "vm", "host": "linux", "agent": "", "customer_id": "c"}
WIN = {"type": "file_write", "pid": 4120, "ppid": 812, "uid": 1001, "comm": "WINWORD.EXE", "file": "C:\\Users\\a\\x.docx", "args": "", "ts": 1_777_000_000_000_000_000,
       "boot_id": "bootW", "monotonic_sequence": 5, "proc_start_ns": 0, "parent_start_ns": 0, "event_uuid": "u2", "coalesced": 1, "machine_id": "win", "host": "linux"}


def S(r, n):
    return r.get(n).state


class Platform(unittest.TestCase):
    def test_from_registry_not_from_host_column(self):
        self.assertEqual(adapt_row(WIN).get("source_platform").value, "windows")     # host says "linux": not trusted
        self.assertEqual(adapt_row(LIN).get("source_platform").value, "linux")
        self.assertEqual((platform_of("exec"), platform_of("file_write")), ("linux", "windows"))

    def test_both_platform_and_unregistered_types_stay_unknown(self):
        for t in ("execve", "telemetry_loss", "some_new_type"):
            r = adapt_row(dict(LIN, type=t))
            self.assertIs(S(r, "source_platform"), A.MISSING, t)
            self.assertIs(S(r, "event_time_ns"), A.MISSING, t)
            self.assertIs(S(r, "monotonic_time_ns"), A.MISSING, t)
            self.assertIs(S(r, "process_start_time_ns"), A.OBSERVED, t)

    def test_pipeline_rows_are_refused(self):
        with self.assertRaises(NotTelemetry):
            adapt_row(dict(LIN, type="detection"))

    def test_bad_input(self):
        for bad in (None, [], "x"):
            with self.assertRaises(TypeError):
                adapt_row(bad)
        for t in (None, "", 5):
            with self.assertRaises(ValueError):
                adapt_row(dict(LIN, type=t))


class Unknown(unittest.TestCase):
    def test_zero_and_empty_are_missing_never_declared_zero(self):
        r = adapt_row(dict(LIN, pid=0, ppid=0, uid=0, boot_id="", monotonic_sequence=0, proc_start_ns=0, parent_start_ns=0, event_uuid="", comm=""))
        for n in ("pid", "ppid", "uid", "boot_id", "monotonic_sequence", "process_start_time_ns", "parent_start_time_ns", "event_id", "comm"):
            self.assertIs(S(r, n), A.MISSING, n)
            self.assertIsNone(number_or_none(r.get(n)), n)

    def test_absent_keys_are_missing_too(self):
        r = adapt_row({"type": "exec"})
        for n in ("pid", "ppid", "uid", "boot_id", "monotonic_sequence", "process_start_time_ns", "event_id", "comm"):
            self.assertIs(S(r, n), A.MISSING, n)

    def test_observed_values(self):
        r = adapt_row(LIN)
        self.assertEqual([r.get(n).value for n in ("pid", "ppid", "uid", "boot_id", "monotonic_sequence", "process_start_time_ns", "parent_start_time_ns", "event_id")],
                         [4242, 1, 1000, "bootA", 77, 123, 9, "u1"])
        self.assertEqual(r.get("comm").value, "bash")

    def test_numeric_strings_are_read_and_junk_is_not(self):
        r = adapt_row(dict(LIN, pid="4242", proc_start_ns=" 123 ", monotonic_sequence="77"))
        self.assertEqual((r.get("pid").value, r.get("process_start_time_ns").value, r.get("monotonic_sequence").value), (4242, 123, 77))
        for junk in ("abc", "-5", -5, 1.5, True, None, "", "1e5", [3]):
            q = adapt_row(dict(LIN, pid=junk, proc_start_ns=junk))
            self.assertIs(S(q, "pid"), A.MISSING, repr(junk))
            self.assertIs(S(q, "process_start_time_ns"), A.MISSING, repr(junk))

    def test_huge_numbers_pass_and_21_digit_strings_do_not(self):
        self.assertEqual(adapt_row(dict(LIN, proc_start_ns="18446744073709551615")).get("process_start_time_ns").value, 2 ** 64 - 1)
        self.assertIs(S(adapt_row(dict(LIN, proc_start_ns="1" * 21)), "process_start_time_ns"), A.MISSING)


class PerPlatform(unittest.TestCase):
    def test_windows_start_time_is_unsupported_not_missing(self):
        r = adapt_row(WIN)
        self.assertIs(S(r, "process_start_time_ns"), A.UNSUPPORTED)
        self.assertIs(S(r, "parent_start_time_ns"), A.UNSUPPORTED)

    def test_windows_start_time_if_it_ever_arrives_is_used(self):
        self.assertEqual(adapt_row(dict(WIN, proc_start_ns=99)).get("process_start_time_ns").value, 99)

    def test_clocks(self):
        lin, win = adapt_row(LIN), adapt_row(WIN)
        self.assertEqual((S(lin, "monotonic_time_ns"), S(lin, "event_time_ns")), (A.OBSERVED, A.NOT_COLLECTED))
        self.assertEqual((S(win, "event_time_ns"), S(win, "monotonic_time_ns")), (A.OBSERVED, A.UNSUPPORTED))
        self.assertIs(S(adapt_row(dict(LIN, ts=0)), "monotonic_time_ns"), A.MISSING)
        self.assertIs(S(adapt_row(dict(WIN, ts=0)), "event_time_ns"), A.MISSING)

    def test_user_and_exe(self):
        lin, win = adapt_row(LIN), adapt_row(WIN)
        self.assertEqual((S(lin, "user"), S(lin, "exe_path")), (A.UNSUPPORTED, A.NOT_COLLECTED))
        self.assertEqual((S(win, "user"), S(win, "exe_path")), (A.NOT_COLLECTED, A.UNSUPPORTED))

    def test_windows_process_exec_path_slot_is_not_a_path(self):
        r = adapt_row(dict(WIN, type="process_exec", file="cmd.exe /c dir", args="cmd.exe /c dir"))
        self.assertIs(S(r, "path"), A.MISSING)
        self.assertEqual(r.get("cmdline").value, "cmd.exe /c dir")
        self.assertIs(S(adapt_row(dict(WIN, type="process_exec", args="")), "cmdline"), A.MISSING)

    def test_cmdline_only_on_process_start(self):
        self.assertIs(S(adapt_row(WIN), "cmdline"), A.UNSUPPORTED)
        self.assertIs(S(adapt_row(dict(LIN, type="open")), "cmdline"), A.UNSUPPORTED)
        self.assertEqual(adapt_row(LIN).get("cmdline").value, "ls -l")


class Truncation(unittest.TestCase):
    def test_limits_match_the_agent_adapters(self):
        lin = adapt_row(dict(LIN, type="open", file="a" * (L.PATH_TRUNCATION_AT - 1)))
        self.assertIs(S(lin, "path"), A.OBSERVED)
        self.assertIs(S(adapt_row(dict(LIN, type="open", file="a" * L.PATH_TRUNCATION_AT)), "path"), A.TRUNCATED)
        self.assertIs(S(adapt_row(dict(WIN, file="a" * (W.PATH_TRUNCATION_AT - 1))), "path"), A.OBSERVED)
        self.assertIs(S(adapt_row(dict(WIN, file="a" * W.PATH_TRUNCATION_AT)), "path"), A.TRUNCATED)

    def test_unknown_platform_uses_the_smaller_limit(self):
        small = min(L.PATH_TRUNCATION_AT, W.PATH_TRUNCATION_AT)
        self.assertIs(S(adapt_row(dict(LIN, type="some_new_type", file="a" * small)), "path"), A.TRUNCATED)
        self.assertIs(S(adapt_row(dict(LIN, type="some_new_type", file="a" * (small - 1))), "path"), A.OBSERVED)

    def test_comm_cut_at_15_bytes(self):
        self.assertIs(S(adapt_row(dict(LIN, comm="a" * 14)), "comm"), A.OBSERVED)
        self.assertIs(S(adapt_row(dict(LIN, comm="a" * 15)), "comm"), A.TRUNCATED)

    def test_multibyte_is_counted_in_bytes(self):
        self.assertIs(S(adapt_row(dict(WIN, file="é" * 28)), "path"), A.TRUNCATED)        # 56 bytes


class Network(unittest.TestCase):
    def test_connect_uses_daddr_and_dport_and_leaves_path_missing(self):
        r = adapt_row({"type": "connect", "pid": 1, "daddr": "10.0.0.5", "dport": 443, "file": ""})
        self.assertEqual((r.get("dst_addr").value, r.get("dst_port").value), ("10.0.0.5", 443))
        self.assertIs(S(r, "path"), A.MISSING)
        self.assertEqual(r.get("dst_addr").provenance, "gateway")

    def test_missing_destination(self):
        r = adapt_row({"type": "net_connect", "pid": 1, "daddr": "", "dport": 0})
        self.assertIs(S(r, "dst_addr"), A.MISSING)
        self.assertIs(S(r, "dst_port"), A.MISSING)
        for port in (65536, "70000"):
            self.assertIs(S(adapt_row({"type": "connect", "dport": port}), "dst_port"), A.MISSING)
        self.assertEqual(adapt_row({"type": "connect", "dport": "65535"}).get("dst_port").value, 65535)

    def test_not_network(self):
        r = adapt_row(dict(WIN, daddr="1.2.3.4", dport=80))
        self.assertIs(S(r, "dst_addr"), A.UNSUPPORTED)
        self.assertIs(S(r, "dst_port"), A.UNSUPPORTED)


class Occurrences(unittest.TestCase):
    def test_coalesced(self):
        r = adapt_row(dict(LIN, type="connect", coalesced=5))
        self.assertEqual(r.get("attributes").value, {"coalesced": "5"})
        self.assertEqual(occurrences(r), 5)
        self.assertIs(S(adapt_row(LIN), "attributes"), A.MISSING)

    def test_occurrences_floor_is_one(self):
        for v in (0, None, -3, "x", True, 1):
            self.assertEqual(occurrences({"coalesced": v}), 1, repr(v))
        self.assertEqual(occurrences({"coalesced": "7"}), 7)
        self.assertEqual(occurrences({}), 1)
        self.assertEqual(occurrences("not a row"), 1)


class Integrity(unittest.TestCase):
    def test_native_row_is_kept_and_input_not_changed(self):
        before = copy.deepcopy(LIN)
        r = adapt_row(LIN)
        self.assertEqual(LIN, before)
        self.assertEqual(r.native_payload, before)
        r.native_payload["pid"] = 1
        self.assertEqual(LIN["pid"], 4242)

    def test_only_contract_fields_are_produced(self):
        for row in (LIN, WIN, dict(LIN, type="connect", daddr="1.1.1.1", dport=1, coalesced=3)):
            self.assertLessEqual(set(adapt_row(row).fields), set(FIELD_BY_NAME))

    def test_entity_id_linux_yes_windows_no(self):
        self.assertIs(entity.process_entity_id(adapt_row(LIN), "vm").state, A.DERIVED)
        w = entity.process_entity_id(adapt_row(WIN), "win")
        self.assertIs(w.state, A.MISSING)
        self.assertIn("process_start_time_ns", w.note)

    def test_entity_id_needs_boot_id_from_the_row(self):
        f = entity.process_entity_id(adapt_row(dict(LIN, boot_id="")), "vm")
        self.assertIs(f.state, A.MISSING)
        self.assertIn("boot_id", f.note)

    def test_same_process_same_id_other_boot_other_id(self):
        a = entity.process_entity_id(adapt_row(LIN), "vm").value
        self.assertEqual(a, entity.process_entity_id(adapt_row(dict(LIN, file="/x")), "vm").value)
        self.assertNotEqual(a, entity.process_entity_id(adapt_row(dict(LIN, boot_id="bootB")), "vm").value)


if __name__ == "__main__":
    unittest.main()
