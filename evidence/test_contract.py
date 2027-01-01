import unittest

from evidence.contract import Confidence, Edge, Finding, Relation, file_edge, parent_edge
from telemetry import linux_adapter as L, windows_adapter as W

LIN_EXEC = {"event_type": "exec", "pid": 10, "ppid": 1, "uid": 0, "comm": "sh", "ts": 5, "start_time_ns": 700, "parent_start_time_ns": 300}
WIN_EXEC = {"type": "process_exec", "pid": 10, "ppid": 1, "uid": 1001, "comm": "cmd.exe", "ts": 1_777_000_000_000_000_000, "cmdline": "/c x"}


class Edges(unittest.TestCase):
    def test_linux_with_start_times_is_observed(self):
        e = parent_edge(L.adapt(LIN_EXEC), "r1")
        self.assertIs(e.relation, Relation.OBSERVED)
        self.assertEqual((e.src, e.dst, e.sources), ("pid:1@300", "pid:10@700", ("r1",)))

    def test_linux_without_parent_start_time_is_only_inferred(self):
        e = parent_edge(L.adapt(dict(LIN_EXEC, parent_start_time_ns=0)), "r1")
        self.assertIs(e.relation, Relation.INFERRED)
        self.assertIn("parent_start_time_ns (missing)", e.basis)
        self.assertEqual(e.sources, ())

    def test_windows_parent_link_is_inferred_never_observed(self):
        e = parent_edge(W.adapt(WIN_EXEC), "r2")
        self.assertIs(e.relation, Relation.INFERRED)
        self.assertIn("unsupported", e.basis)

    def test_missing_ids_are_unknown_not_zero_pid(self):
        e = parent_edge(W.adapt(dict(WIN_EXEC, ppid=0)), "r2")
        self.assertIs(e.relation, Relation.UNKNOWN)
        self.assertEqual((e.src, e.dst), ("?", "?"))
        e = parent_edge(L.adapt({"event_type": "exec"}), "r3")
        self.assertIs(e.relation, Relation.UNKNOWN)

    def test_file_edge_states(self):
        w = {"event_type": "write", "pid": 4, "uid": 1000, "path": "/home/u/a", "start_time_ns": 9, "ts": 1}
        self.assertIs(file_edge(L.adapt(w), "r").relation, Relation.OBSERVED)
        self.assertIs(file_edge(L.adapt(dict(w, start_time_ns=0)), "r").relation, Relation.INFERRED)
        cut = file_edge(L.adapt(dict(w, path="a" * 70)), "r")
        self.assertIs(cut.relation, Relation.INFERRED)
        self.assertIn("truncated", cut.basis)
        self.assertIs(file_edge(L.adapt({"event_type": "write", "pid": 4}), "r").relation, Relation.UNKNOWN)

    def test_wrong_event_kind_refused(self):
        with self.assertRaises(ValueError):
            parent_edge(L.adapt({"event_type": "write", "pid": 1}), "r")
        with self.assertRaises(ValueError):
            file_edge(L.adapt(LIN_EXEC), "r")

    def test_observed_edge_needs_sources_and_every_edge_a_basis(self):
        with self.assertRaises(ValueError):
            Edge("spawned", "a", "b", Relation.OBSERVED, "x")
        with self.assertRaises(ValueError):
            Edge("spawned", "a", "b", Relation.INFERRED, "")


class Findings(unittest.TestCase):
    def _edges(self):
        return (parent_edge(L.adapt(LIN_EXEC), "r1"), parent_edge(W.adapt(WIN_EXEC), "r2"), parent_edge(L.adapt({"event_type": "exec"}), "r3"))

    def test_summary_separates_observed_inferred_unknown(self):
        f = Finding("f1", "rule:R014@v1", self._edges(), (), ("Windows process start time",), Confidence(0.6, "uncalibrated rule weight"))
        s = f.summary()
        self.assertEqual(s["edges"], {"observed": 1, "inferred": 1, "unknown": 1})
        self.assertAlmostEqual(s["observed_share"], 1 / 3)
        self.assertFalse(s["all_observed"])
        self.assertEqual(s["missing_telemetry"], ["Windows process start time"])

    def test_all_observed_only_when_nothing_inferred(self):
        f = Finding("f2", "rule:x", (parent_edge(L.adapt(LIN_EXEC), "r1"),), (), (), Confidence(0.9, "test"))
        self.assertTrue(f.summary()["all_observed"])

    def test_unknown_only_support_is_not_all_observed(self):
        f = Finding("f3", "rule:x", (parent_edge(L.adapt({"event_type": "exec"}), "r3"),), (), (), Confidence(0.2, "test"))
        self.assertFalse(f.summary()["all_observed"])
        self.assertEqual(f.summary()["observed_share"], 0.0)

    def test_finding_needs_support_origin_and_confidence_meaning(self):
        ok = self._edges()
        for args in (("", "r", ok), ("f", "", ok), ("f", "r", ())):
            with self.assertRaises(ValueError):
                Finding(args[0], args[1], args[2], (), (), Confidence(0.5, "m"))
        with self.assertRaises(ValueError):
            Confidence(0.5, " ")
        with self.assertRaises(ValueError):
            Confidence(1.5, "m")


class Isolation(unittest.TestCase):
    def test_graph_module_not_imported_and_nothing_live_imports_evidence(self):
        import os, re, sys
        self.assertNotIn("graph", sys.modules.get("evidence.contract").__dict__)
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        hits = []
        for dp, dn, fs in os.walk(root):
            dn[:] = [d for d in dn if d not in (".git", "node_modules", "evidence", "target", "vendor")]
            for f in fs:
                if f.endswith(".py"):
                    with open(os.path.join(dp, f), encoding="utf-8", errors="replace") as fh:
                        if re.search(r"^\s*(from|import)\s+evidence\b", fh.read(), re.M):
                            hits.append(os.path.relpath(os.path.join(dp, f), root))
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
