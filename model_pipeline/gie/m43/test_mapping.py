"""Mapping tests: every row of the specification's mapping, limits and flags rules, on SYNTHETIC streams with known answers."""
import os
import unittest

os.environ.setdefault("GHOST_INTERNAL_SECRET", "x")

from model_pipeline.gie.m43 import extract as X
from model_pipeline.gie.m43 import fixtures as FX
from model_pipeline.gie.m43 import run_m43 as R
from model_pipeline.gie.m43 import states as S
from model_pipeline.gie.m43 import view as W
from model_pipeline.gie.m43 import vocab as V


def windows_of(stream):
    v, raw, c = R.run_stream(stream, keep_vectors=True)
    return v, raw, c, [x[3] for x in v.vectors]


class Mapping(unittest.TestCase):
    def test_write_rate_counts_only_writes_with_a_path(self):
        _, _, _, cv = windows_of(FX.stream_basic())
        self.assertEqual(cv[0]["m43_write_rate"], 12.0)            # 3 writes / 0.25 min
        self.assertEqual(cv[0]["m43_write_unresolved_rate"], 4.0)  # 1 write without a path, kept apart
        self.assertEqual(cv[1]["m43_write_rate"], 8.0)

    def test_rename_and_unlink_are_separate_components(self):
        _, _, _, cv = windows_of(FX.stream_basic())
        self.assertEqual(cv[0]["m43_rename_rate"], 8.0)
        self.assertEqual(cv[0]["m43_unlink_rate"], 4.0)
        self.assertEqual(cv[1]["m43_rename_rate"], 0.0)

    def test_unique_ext_writes_is_a_raw_count_per_window_not_scaled(self):
        _, _, _, cv = windows_of(FX.stream_basic())
        self.assertEqual(cv[0]["m43_unique_ext_writes"], 3.0)      # .docx, .pdf (writes) and .xlsx (rename destination); .locked is not sensitive
        self.assertEqual(cv[1]["m43_unique_ext_writes"], 1.0)      # two writes to the same extension
        for w in cv:
            self.assertNotIn(w["m43_unique_ext_writes"], (240.0, 720.0))
        self.assertIn("raw count", V.UNIT["m43_unique_ext_writes"])
        self.assertIn("not scaled", V.UNIT["m43_unique_ext_writes"])

    def test_ext_ratio_is_distinct_extensions_over_path_events(self):
        _, _, _, cv = windows_of(FX.stream_basic())
        self.assertAlmostEqual(cv[0]["m43_ext_ratio"], 3.0 / 5.0)   # 3 distinct over 3 writes with a path + 2 renames
        self.assertAlmostEqual(cv[1]["m43_ext_ratio"], 1.0 / 2.0)
        self.assertLessEqual(max(w["m43_ext_ratio"] for w in cv), 1.0)

    def test_entropy_uses_exact_paths_only(self):
        v, _, _, cv = windows_of(FX.stream_basic())
        self.assertEqual(cv[0]["m43_entropy_open_rate"], 2 * 240.0)   # /dev/urandom and /dev/random; /dev/rtc0 is excluded
        self.assertEqual(v.totals["entropy_exact"], 2)
        self.assertEqual(v.totals["entropy_other"], 1)

    def test_rename_path_is_a_destination_only_extension_is_of_the_new_name(self):
        wc = X.WindowCounts(W.v1_module())
        wc.observe(FX.ev(0, "rename", path="/home/u/report.docx.locked"))
        self.assertEqual(wc.exts, set())                       # .locked is not a sensitive extension: the old .docx cannot be seen
        wc.observe(FX.ev(1, "rename", path="/home/u/report.docx"))
        self.assertEqual(wc.exts, {".docx"})

    def test_rename_without_a_path_counts_for_the_rate_but_not_for_extensions(self):
        wc = X.WindowCounts(W.v1_module())
        wc.observe(FX.ev(0, "rename", path=""))
        self.assertEqual((wc.rename, wc.rename_path, wc.ext_events), (1, 0, 0))

    def test_paths_at_the_agent_limit_are_counted(self):
        wc = X.WindowCounts(W.v1_module())
        p55 = "/home/u/" + "x" * 42 + ".docx"
        p54 = p55[:-1]
        self.assertEqual((len(p55), len(p54)), (55, 54))
        wc.observe(FX.ev(0, "write", path=p55))
        wc.observe(FX.ev(1, "write", path=p54))
        self.assertEqual((wc.ext_events, wc.at_limit), (2, 1))

    def test_write_flags_are_a_file_descriptor_and_never_change_a_value(self):
        a = windows_of(FX.stream_basic())[3]
        zeroed = [dict(e, flags=0) for e in FX.stream_basic()]
        b = windows_of(zeroed)[3]
        huge = [dict(e, flags=65535) for e in FX.stream_basic()]
        c = windows_of(huge)[3]
        self.assertEqual(a, b)
        self.assertEqual(a, c)

    def test_open_events_never_create_write_intent(self):
        v, raw, c, cv = windows_of(FX.stream_open_flags())
        self.assertTrue(all(all(x == 0.0 for x in w.values()) for w in cv))
        self.assertEqual(sum(v.totals[k] for k in ("write_path", "write_nopath", "rename", "unlink", "entropy_exact", "entropy_other")), 0)

    def test_state_is_unavailable_and_value_masked_when_no_event_of_the_type_exists(self):
        v, raw, c = R.run_stream(FX.stream_no_file_events())
        r = R.build(v, raw, c)
        for n in V.NAMES:
            self.assertEqual(r["candidates"][n]["state"], S.UNAVAILABLE, n)
            self.assertTrue(r["candidates"][n]["masked"], n)
            self.assertIsNone(S.masked(r["candidates"][n]["state"], 0.0))

    def test_an_available_candidate_keeps_its_real_zero(self):
        self.assertEqual(S.masked(S.ZERO, 0.0), 0.0)
        self.assertEqual(S.masked(S.NONZERO, 3.0), 3.0)

    def test_entities_are_separate_windows(self):
        s = [FX.ev(0.1, "write", comm="a", path="/h/x.docx"), FX.ev(0.2, "write", comm="b", path="/h/y.pdf"), FX.ev(0.3, "write", comm="a", uid=0, path="/h/z.docx")]
        v, _, _, cv = windows_of(s)
        self.assertEqual(len(cv), 3)
        self.assertTrue(all(w["m43_write_rate"] == 4.0 for w in cv))

    def test_out_of_order_events_are_skipped_and_reconciled(self):
        s = [FX.ev(20.0, "write", path="/h/a.docx"), FX.ev(1.0, "write", path="/h/b.docx"), FX.ev(21.0, "write", path="/h/c.docx")]
        v, raw, c = R.run_stream(s)
        self.assertEqual(c["out_of_order_skipped"], 1)
        r = R.build(v, raw, c)
        self.assertTrue(r["reconcile_ok"])
        self.assertEqual(r["reconcile"]["write_path"]["raw"], 3)

    def test_own_engine_events_are_skipped(self):
        s = [FX.ev(0.0, "write", comm="detection:engine", path="/h/a.docx"), FX.ev(1.0, "write", path="/h/b.docx")]
        v, raw, c = R.run_stream(s)
        self.assertEqual(c["own_engine_events_skipped"], 1)
        self.assertEqual(v.totals["write_path"], 1)

    def test_live_vector_equals_direct_use_of_the_live_extractor(self):
        v1 = W.v1_module()
        stream = FX.stream_basic() + FX.stream_open_flags()[:0]
        v, _, _, _ = windows_of(stream)
        got = {(round(t, 3), k): vec for t, k, vec, _ in v.vectors}
        groups = {}
        t0 = stream[0]["ts"]
        for e in stream:
            i = int((e["ts"] - t0) // 15.0)
            groups.setdefault((i, W.entity_key(e)), []).append(e)
        for (i, k), evs in groups.items():
            fw = v1.FeatureWindow(entity_id=k, window_start=t0 + i * 15.0, window_sec=15.0)
            for e in evs:
                fw.add_event(e)
            self.assertEqual(got[(round(t0 + i * 15.0, 3), k)], fw.to_vector())

    def test_the_live_sensitive_list_is_the_one_used(self):
        wc = X.WindowCounts(W.v1_module())
        wc.observe(FX.ev(0, "write", path="/h/a.env"))
        wc.observe(FX.ev(1, "write", path="/h/a.txt"))
        self.assertEqual(wc.exts, {".env"})
        self.assertEqual(V.NAMES, tuple(n for n in V.NAMES))
        self.assertEqual(len(V.NAMES), 7)
        self.assertEqual(V.WINDOW_S, 15.0)

    def test_mapping_table_is_pinned(self):
        self.assertEqual([c[0] for c in V.CANDIDATES], ["m43_write_rate", "m43_write_unresolved_rate", "m43_rename_rate", "m43_unlink_rate", "m43_unique_ext_writes",
                                                       "m43_ext_ratio", "m43_entropy_open_rate"])
        self.assertEqual({c[0]: c[1] for c in V.CANDIDATES}["m43_unique_ext_writes"], ("write", "rename"))
        self.assertEqual(V.ENTROPY_PATHS, ("/dev/urandom", "/dev/random"))
        self.assertEqual((V.PARTIAL_SHARE, V.MIN_SUPPORT, V.PATH_LIMIT, V.RATIO_TOL, V.CORR_FLAG), (0.01, 20, 55, 1e-9, 0.95))
        self.assertEqual(V.DIAGNOSTIC, frozenset({"m43_write_unresolved_rate"}))


if __name__ == "__main__":
    unittest.main()
