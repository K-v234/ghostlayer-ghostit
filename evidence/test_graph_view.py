import unittest

from evidence import graph_view as G
from evidence.contract import Relation as Rel
from telemetry import linux_adapter as L, windows_adapter as W
from telemetry.availability import Availability as A, Field
from telemetry.conformance import SCENARIOS
from telemetry.record import CanonicalRecord


def net(pid=5, st=100, addr="10.0.0.1", port=443, addr_state=A.OBSERVED):
    f = {"pid": Field(A.OBSERVED, pid)}
    if st is not None:
        f["process_start_time_ns"] = Field(A.OBSERVED, st)
    if addr is not None:
        f["dst_addr"] = Field(addr_state, addr)
    if port is not None:
        f["dst_port"] = Field(A.OBSERVED, port)
    return CanonicalRecord("connect", {"event_type": "connect"}, f)


def proc(pid, st, ppid=1, pst=1):
    return CanonicalRecord("exec", {"event_type": "exec"}, {"pid": Field(A.OBSERVED, pid), "ppid": Field(A.OBSERVED, ppid),
                           "process_start_time_ns": Field(A.OBSERVED, st), "parent_start_time_ns": Field(A.OBSERVED, pst)})


class NetEdge(unittest.TestCase):
    def test_full_evidence_is_observed_and_names_the_record(self):
        e = G.net_edge(net(), "r1")
        self.assertIs(e.relation, Rel.OBSERVED)
        self.assertEqual((e.src, e.dst, e.sources), ("pid:5@100", "10.0.0.1:443", ("r1",)))

    def test_missing_start_time_port_or_truncation_is_inferred_with_reason(self):
        for kw, word in ((dict(st=None), "start time"), (dict(port=None), "port"), (dict(addr_state=A.TRUNCATED), "truncated")):
            e = G.net_edge(net(**kw), "r")
            self.assertIs(e.relation, Rel.INFERRED, kw)
            self.assertIn(word, e.basis)

    def test_no_pid_or_no_address_is_unknown(self):
        self.assertIs(G.net_edge(net(addr=None), "r").relation, Rel.UNKNOWN)
        rec = CanonicalRecord("connect", {}, {"dst_addr": Field(A.OBSERVED, "1.1.1.1")})
        self.assertIs(G.net_edge(rec, "r").relation, Rel.UNKNOWN)

    def test_wrong_type_refused(self):
        with self.assertRaises(ValueError):
            G.net_edge(proc(1, 1), "r")


class EdgesFrom(unittest.TestCase):
    def test_every_record_is_an_edge_or_a_counted_skip(self):
        recs = []
        for i, (_n, ln, wn, _c) in enumerate(SCENARIOS):
            recs += [("l%d" % i, L.adapt(ln)), ("w%d" % i, W.adapt(wn))]
        edges, skipped = G.edges_from(recs)
        self.assertEqual(len(edges) + sum(skipped.values()), len(recs))
        self.assertEqual(skipped, {"process_exit": 2})

    def test_real_windows_process_start_can_never_be_observed_today(self):
        _n, _ln, wn, _c = SCENARIOS[0]
        e, _ = G.edges_from([("w", W.adapt(wn))])
        self.assertIs(e[0].relation, Rel.INFERRED)

    def test_unmapped_native_type_is_counted_not_dropped(self):
        _e, s = G.edges_from([("x", CanonicalRecord("totally_new_type", {}, {}))])
        self.assertEqual(s, {"totally_new_type": 1})


class Ambiguity(unittest.TestCase):
    def test_pid_reuse_is_reported(self):
        amb = G.ambiguous_pids([("a", proc(7, 100)), ("b", proc(7, 200)), ("c", proc(8, 100))])
        self.assertEqual(amb, {"pid:7": (100, 200)})

    def test_same_pid_same_start_is_not_ambiguous_and_missing_start_is_ignored(self):
        self.assertEqual(G.ambiguous_pids([("a", proc(7, 100)), ("b", proc(7, 100))]), {})
        nost = CanonicalRecord("exec", {}, {"pid": Field(A.OBSERVED, 7)})
        self.assertEqual(G.ambiguous_pids([("a", proc(7, 100)), ("b", nost)]), {})


class Gap(unittest.TestCase):
    def test_gap_counts_and_share(self):
        obs, inf = G.net_edge(net(), "a"), G.net_edge(net(st=None), "b")
        unk = G.net_edge(net(addr=None), "c")
        g = G.legacy_claim_gap([obs, inf, unk])
        self.assertEqual((g["edges"], g["observed"], g["inferred"], g["unknown"], g["overclaimed"]), (3, 1, 1, 1, 2))
        self.assertAlmostEqual(g["overclaimed_share"], 2 / 3)
        self.assertEqual(g["claimed_as_fact_by_pid_only_graph"], 3)

    def test_empty_has_no_share_not_zero(self):
        self.assertIsNone(G.legacy_claim_gap([])["overclaimed_share"])

    def test_edges_touching_ambiguous_pid(self):
        e = G.net_edge(net(st=None), "a")            # src is bare "pid:5"
        self.assertEqual(G.legacy_claim_gap([e], {"pid:5": (1, 2)})["edges_touching_ambiguous_pid"], 1)
        self.assertEqual(G.legacy_claim_gap([e], {"pid:6": (1, 2)})["edges_touching_ambiguous_pid"], 0)


if __name__ == "__main__":
    unittest.main()
