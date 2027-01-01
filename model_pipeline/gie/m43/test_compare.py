"""State logic, duplicate and correlation checks, and feature-level comparison numbers."""
import os
import unittest

os.environ.setdefault("GHOST_INTERNAL_SECRET", "x")

from model_pipeline.gie.m43 import compare as CP
from model_pipeline.gie.m43 import dupcheck as D
from model_pipeline.gie.m43 import fixtures as FX
from model_pipeline.gie.m43 import run_m43 as R
from model_pipeline.gie.m43 import states as S
from model_pipeline.gie.m43 import vocab as V


def ev(applies, usable, pathdep=0, at_limit=0):
    return dict(applies=applies, usable=usable, pathdep=pathdep, at_limit=at_limit)


class States(unittest.TestCase):
    def test_unavailable_without_events(self):
        self.assertEqual(S.classify("m43_write_rate", ev(0, 0), 0, 10, [], {})[0], S.UNAVAILABLE)

    def test_unavailable_when_none_usable(self):
        self.assertEqual(S.classify("m43_write_rate", ev(50, 0), 0, 10, [], {})[0], S.UNAVAILABLE)

    def test_coverage_boundary(self):
        self.assertEqual(S.classify("m43_write_rate", ev(100, 99), 5, 10, [], {})[0], S.NONZERO)      # exactly 99 %: not partial
        self.assertEqual(S.classify("m43_write_rate", ev(100, 98), 5, 10, [], {})[0], S.PARTIAL)

    def test_path_limit_boundary(self):
        self.assertEqual(S.classify("m43_unique_ext_writes", ev(100, 100, 100, 1), 5, 10, [], {})[0], S.NONZERO)   # exactly 1 %: not partial
        self.assertEqual(S.classify("m43_unique_ext_writes", ev(100, 100, 100, 2), 5, 10, [], {})[0], S.PARTIAL)

    def test_zero_and_nonzero(self):
        self.assertEqual(S.classify("m43_unlink_rate", ev(10, 10), 0, 10, [], {})[0], S.ZERO)
        self.assertEqual(S.classify("m43_unlink_rate", ev(10, 10), 1, 10, [], {})[0], S.NONZERO)

    def test_derived_from_an_available_value_only(self):
        rel = [dict(a="file_write_rate", b="m43_unlink_rate", ratio=2.0, support=30)]
        self.assertEqual(S.classify("m43_unlink_rate", ev(10, 10), 5, 10, rel, {})[0], S.DERIVED)
        self.assertEqual(S.classify("m43_unlink_rate", ev(10, 10), 5, 10, rel, {"file_write_rate": S.UNAVAILABLE})[0], S.NONZERO)

    def test_precedence_unavailable_over_derived_over_partial(self):
        rel = [dict(a="file_write_rate", b="m43_write_rate", ratio=2.0, support=30)]
        self.assertEqual(S.classify("m43_write_rate", ev(10, 0), 5, 10, rel, {})[0], S.UNAVAILABLE)
        self.assertEqual(S.classify("m43_write_rate", ev(100, 50), 5, 10, rel, {})[0], S.DERIVED)

    def test_diagnostic_is_never_partial(self):
        self.assertEqual(S.classify("m43_write_unresolved_rate", ev(100, 1), 1, 10, [], {})[0], S.NONZERO)
        self.assertEqual(S.classify("m43_write_unresolved_rate", ev(0, 0), 0, 10, [], {})[0], S.UNAVAILABLE)

    def test_digest_is_stable_and_sensitive(self):
        self.assertEqual(S.digest({"a": 1}), S.digest({"a": 1}))
        self.assertNotEqual(S.digest({"a": 1}), S.digest({"a": 2}))


class Relations(unittest.TestCase):
    def rows(self, n, ratio=2.0, drift=0.0):
        return [(float(i + 1), float(i + 1) * ratio * (1 + drift * (i % 2))) for i in range(n)]

    def test_exact_multiple_found(self):
        r = S.exact_relations(self.rows(30), ["a", "b"], 1)
        self.assertEqual(len(r), 1)
        self.assertAlmostEqual(r[0]["ratio"], 2.0)
        self.assertEqual(r[0]["support"], 30)

    def test_support_floor(self):
        self.assertEqual(S.exact_relations(self.rows(19), ["a", "b"], 1), [])
        self.assertEqual(len(S.exact_relations(self.rows(20), ["a", "b"], 1)), 1)

    def test_tolerance(self):
        self.assertEqual(S.exact_relations(self.rows(30, drift=1e-7), ["a", "b"], 1), [])
        self.assertEqual(len(S.exact_relations(self.rows(30, drift=1e-11), ["a", "b"], 1)), 1)

    def test_different_nonzero_windows_is_not_a_relation(self):
        rows = self.rows(30) + [(1.0, 0.0)]
        self.assertEqual(S.exact_relations(rows, ["a", "b"], 1), [])

    def test_only_candidate_columns_are_the_later_member(self):
        rows = [(float(i + 1), float(i + 1) * 3, float(i + 1) * 5) for i in range(30)]
        r = S.exact_relations(rows, ["live1", "live2", "m43_x"], 2)
        self.assertEqual(sorted((x["a"], x["b"]) for x in r), [("live1", "m43_x"), ("live2", "m43_x")])


class Correlation(unittest.TestCase):
    def test_spearman_known_values(self):
        self.assertAlmostEqual(D.spearman([1, 2, 3, 4], [10, 20, 30, 40]), 1.0)
        self.assertAlmostEqual(D.spearman([1, 2, 3, 4], [40, 30, 20, 10]), -1.0)
        self.assertAlmostEqual(D.spearman([1, 2, 3, 4, 5], [1, 3, 2, 5, 4]), 0.8)
        self.assertIsNone(D.spearman([1, 1, 1], [1, 2, 3]))
        self.assertIsNone(D.spearman([1], [1]))

    def test_ties_get_average_ranks(self):
        self.assertEqual(list(D._ranks(__import__("numpy").array([5.0, 5.0, 1.0]))), [2.5, 2.5, 1.0])

    def test_pairs_flag_duplicates_and_skip_unavailable(self):
        rows = [(float(i + 1), float(i + 1) * 2, float((i * 7) % 11 + 1)) for i in range(40)]
        names = ["live", "m43_a", "m43_b"]
        out = D.pair_correlations(rows, names, 1)
        d = {(x["a"], x["b"]): x for x in out}
        self.assertEqual(d[("live", "m43_a")]["flag"], "DUPLICATE_CANDIDATE")
        self.assertEqual(d[("live", "m43_a")]["rho"], 1.0)
        self.assertEqual(d[("live", "m43_b")]["flag"], "")
        self.assertNotIn(("live", "m43_b"), {(x["a"], x["b"]) for x in D.pair_correlations(rows, names, 1, skip=["m43_b"])})

    def test_a_perfect_negative_correlation_is_flagged_too(self):
        rows = [(float(i + 1), float(41 - i)) for i in range(40)]
        out = D.pair_correlations(rows, ["live", "m43_a"], 1)
        self.assertEqual(out[0]["rho"], -1.0)
        self.assertEqual(out[0]["flag"], "DUPLICATE_CANDIDATE")

    def test_cooccurrence(self):
        names = ["m43_write_rate", "m43_rename_rate", "m43_unlink_rate"]
        rows = [(1, 1, 0), (1, 0, 0), (0, 1, 1), (1, 1, 1), (0, 0, 0)]
        c = D.cooccurrence(rows, names)
        self.assertEqual(c, dict(any=4, write_rename=2, write_unlink=1, rename_unlink=2, all_three=1))


class Comparison(unittest.TestCase):
    def test_distribution(self):
        d = CP.distribution([1.0, 2.0, 3.0, 4.0])
        self.assertEqual((d["p50"], d["max"], d["distinct"]), (2.5, 4.0, 4))
        self.assertEqual(CP.distribution([]), dict(p50=None, p90=None, p99=None, max=None, distinct=0))

    def test_changed_windows(self):
        rows = [(1, 0), (1, 1), (0, 1), (0, 0), (0, 1)]
        self.assertEqual(CP.changed_windows(rows, 1, 0), (2, 1, 1))

    def test_live_file_write_rate_built_only_from_non_writes_is_reported(self):
        v, raw, c = R.run_stream(FX.stream_lolbin_only(25))
        r = R.build(v, raw, c)
        f = r["live_file_write_rate_composition"]
        self.assertEqual((f["nonzero_windows"], f["nonzero_windows_without_any_real_write"], f["share"]), (25, 25, 1.0))

    def test_duplicate_detection_on_a_stream(self):
        v, raw, c = R.run_stream(FX.stream_multiple(30))
        r = R.build(v, raw, c)
        # write 2 per window, rename 1, unlink 1 -> rename and unlink are exact multiples of each other and of the write rate
        self.assertEqual(r["candidates"]["m43_unlink_rate"]["state"], S.DERIVED)
        self.assertTrue(any(x["a"] == "m43_rename_rate" and x["b"] == "m43_unlink_rate" for x in r["relations"]))
        self.assertEqual(r["candidates"]["m43_rename_rate"]["state"], S.DERIVED)   # also an exact multiple of the write rate
        self.assertEqual(r["candidates"]["m43_write_rate"]["state"], S.NONZERO)

    def test_correlation_pairs_are_reported_for_a_stream(self):
        v, raw, c = R.run_stream(FX.stream_multiple(30))
        r = R.build(v, raw, c)
        self.assertTrue(any(x["flag"] == "DUPLICATE_CANDIDATE" for x in r["correlations"]) or r["relations"])
        self.assertEqual(r["cooccurrence"]["all_three"], 30)

    def test_live_write_flags_count_as_a_real_write_in_the_composition_report(self):
        s = [FX.ev(w * 15.0 + 0.1, "open", path="/home/u/f%d.txt" % w, flags=1) for w in range(5)]
        v, raw, c = R.run_stream(s)
        f = R.build(v, raw, c)["live_file_write_rate_composition"]
        self.assertEqual((f["nonzero_windows"], f["nonzero_windows_without_any_real_write"]), (5, 0))

    def test_writes_without_a_path_make_the_write_rate_partial_and_are_named(self):
        v, raw, c = R.run_stream(FX.stream_basic())
        r = R.build(v, raw, c)
        self.assertEqual(r["candidates"]["m43_write_rate"]["state"], S.PARTIAL)
        self.assertEqual((r["candidates"]["m43_write_rate"]["evidence"]["applies"], r["candidates"]["m43_write_rate"]["evidence"]["usable"]), (6, 5))
        self.assertEqual(r["candidates"]["m43_write_unresolved_rate"]["state"], S.NONZERO)

    def test_a_random_stream_reconciles_and_the_live_vector_matches_direct_use(self):
        import random
        from model_pipeline.gie.m43 import view as W
        rnd = random.Random(43)
        types = ["write", "write", "write", "rename", "unlink", "entropy_read", "open", "exec", "connect", "mmap_exec", "setuid"]
        paths = ["", "/h/a.docx", "/h/b.pdf", "/h/c.txt", "/dev/urandom", "/dev/random", "/dev/rtc0", "/h/" + "y" * 60 + ".sql", "/usr/bin/curl"]
        comms = ["bash", "python3", "curl", "rm"]
        stream = [FX.ev(i * 0.05 + rnd.random() * 0.01, rnd.choice(types), comm=rnd.choice(comms), uid=rnd.choice([0, 1000]), path=rnd.choice(paths), flags=rnd.choice([0, 1, 2, 65]),
                        pid=rnd.randint(1, 50), ppid=rnd.randint(0, 50)) for i in range(6000)]
        v, raw, c = R.run_stream(stream, keep_vectors=True)
        self.assertTrue(R.build(v, raw, c)["reconcile_ok"])
        v1 = W.v1_module()
        groups, t0 = {}, stream[0]["ts"]
        for e in stream:
            groups.setdefault((int((e["ts"] - t0) // 15.0), W.entity_key(e)), []).append(e)
        direct = {}
        for (i, k), evs in groups.items():
            fw = v1.FeatureWindow(entity_id=k, window_start=t0 + i * 15.0, window_sec=15.0)
            for e in evs:
                fw.add_event(e)
            direct[(round(t0 + i * 15.0, 3), k)] = fw.to_vector()
        got = {(round(t, 3), k): vec for t, k, vec, _ in v.vectors}
        self.assertEqual(got, direct)

    def test_counts_reconcile_on_every_fixture(self):
        for s in (FX.stream_basic(), FX.stream_multiple(30), FX.stream_open_flags(), FX.stream_no_file_events(), FX.stream_limit_paths(3, 10), FX.stream_lolbin_only(25)):
            v, raw, c = R.run_stream(s)
            self.assertTrue(R.build(v, raw, c)["reconcile_ok"])

    def test_limit_paths_make_the_extension_candidates_partial(self):
        v, raw, c = R.run_stream(FX.stream_limit_paths(3, 10))
        r = R.build(v, raw, c)
        self.assertEqual(r["candidates"]["m43_unique_ext_writes"]["state"], S.PARTIAL)


if __name__ == "__main__":
    unittest.main()
