"""exec_chain_ct (schema v4, offline): fixtures are written from the lab scenario shape, not live captures."""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import features_v2 as V  # noqa: E402
import feature_record as FR  # noqa: E402

T0 = 1790000000.0


def ex(pid, ppid, comm, path=""):
    return {"type": "exec", "pid": pid, "ppid": ppid, "comm": comm, "path": path or "/usr/bin/" + comm}


class Chain(unittest.TestCase):
    def test_python_bash_curl_counts_one(self):
        self.assertEqual(V.exec_chain_count([ex(10, 1, "bash"), ex(11, 10, "python3"), ex(12, 11, "bash"), ex(13, 12, "curl")]), 1)

    def test_single_shell_then_curl_is_not_a_chain(self):
        self.assertEqual(V.exec_chain_count([ex(10, 1, "bash"), ex(13, 10, "curl")]), 0)

    def test_dev_build_many_execs_no_fetch_is_zero(self):
        self.assertEqual(V.exec_chain_count([ex(100 + i, 99, "gcc") for i in range(500)] + [ex(99, 1, "make")]), 0)

    def test_unlinked_events_add_nothing_and_cycles_terminate(self):
        self.assertEqual(V.exec_chain_count([{"type": "exec", "comm": "curl"}]), 0)            # no pid/ppid: cannot be linked
        self.assertEqual(V.exec_chain_count([ex(5, 6, "bash"), ex(6, 5, "bash"), ex(7, 6, "curl")]), 1)   # a pid cycle terminates (each pid counted once)

    def test_windows_names(self):
        self.assertEqual(V.exec_chain_count([ex(1, 9, "cmd.exe"), ex(2, 1, "powershell.exe"), ex(3, 2, "certutil.exe")]), 1)
        self.assertEqual(V.exec_chain_count([ex(2, 1, "powershell.exe"), ex(3, 2, "curl.exe")]), 0)    # one interpreter only

    def test_window_v4_observed_and_record_round_trip(self):
        w = V.WindowV4("e", "linux", window_start=T0)
        for e in [ex(10, 1, "bash"), ex(11, 10, "python3"), ex(12, 11, "bash"), ex(13, 12, "curl")]:
            w.add_event(e)
        v, o, q = w.compute()
        self.assertEqual(v["exec_chain_ct"], 1.0); self.assertTrue(o["exec_chain_ct"])
        rec = FR.writer_record_v4(v, o, T0)
        self.assertEqual(rec["feature_schema_id"], "ghost.behaviour.v4"); self.assertEqual(len(rec["v"]), len(V.NAMES_V4))

    def test_unobserved_when_no_exec_source(self):
        w = V.WindowV4("e", "windows", window_start=T0)
        w.add_event({"type": "net_connect", "pid": 1, "daddr": "1.2.3.4"})
        v, o, q = w.compute()
        self.assertEqual(v["exec_chain_ct"], 0.0)
        self.assertEqual(o["exec_chain_ct"], bool(o["proc_spawn_rate"]))


if __name__ == "__main__":
    unittest.main()
