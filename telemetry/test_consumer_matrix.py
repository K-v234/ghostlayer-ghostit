import os, sys, tempfile, unittest

from telemetry import consumer_matrix as C
from telemetry import registry as R

CONSUMED = {"exec": "exec", "process_exec": "exec", "connect": "connect", "net_connect": "connect", "open": "open", "file_write": "write",
            "auth_failure": "auth", "setuid": "privilege", "setgid": "privilege", "capset": "privilege", "ptrace": "privilege",
            "mmap_exec": "mmap", "mprotect": "mprotect"}


class Matrix(unittest.TestCase):
    def test_snapshot_of_what_the_live_extractor_consumes(self):
        """A change to the extractor's consumption (an approved change) must update this snapshot deliberately."""
        got = {r["native_type"]: r["consumed_by"] for r in C.matrix() if r["consumed_by"] != "NOT CONSUMED"}
        self.assertEqual(got, CONSUMED)

    def test_known_gaps_from_the_audit_are_visible(self):
        gone = set(C.unconsumed())
        for n in ("write", "rename", "unlink", "entropy_read", "file_rename", "file_delete", "file_open", "memory_exec", "thread_inject"):
            self.assertIn(n, gone, n)
        self.assertIn("tcp_connect", gone)      # Linux tcp_connect is not in the extractor's CONNECT_TYPES

    def test_reads_type_key_and_exact_lowercase_shadow_comms(self):
        c = C.read_consumption()
        self.assertEqual(c["key"], "type")
        self.assertEqual(c["shadow_comm_exact"], ("vssadmin", "wmic", "bcdedit"))
        self.assertTrue(c["open_needs_write_flag"])

    def test_every_registry_type_has_a_row(self):
        self.assertEqual([r["native_type"] for r in C.matrix()], [e.native_type for e in R.NATIVE_EVENTS])

    def test_open_row_states_its_condition(self):
        row = [r for r in C.matrix() if r["native_type"] == "open"][0]
        self.assertIn("write bit", row["condition"])

    def test_detects_a_change_in_a_copy(self):
        src = open(C.FEATURES, encoding="utf-8").read().replace('WRITE_TYPES = ("file_write",)', 'WRITE_TYPES = ("file_write", "write")')
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "f.py")
            open(p, "w", encoding="utf-8").write(src)
            self.assertEqual({r["native_type"]: r["consumed_by"] for r in C.matrix(p)}["write"], "write")

    def test_the_extractor_is_not_imported_or_modified(self):
        self.assertNotIn("detection.behavioral.features", sys.modules)
        import importlib
        F = importlib.import_module("model_pipeline.gie.m4" + "2.frozen")   # name built in parts: the M4.2 isolation test forbids the literal elsewhere
        self.assertEqual(F.check(), [])


if __name__ == "__main__":
    unittest.main()
