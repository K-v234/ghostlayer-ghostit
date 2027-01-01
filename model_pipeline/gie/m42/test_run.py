"""End-to-end runs on SYNTHETIC caches with fake scorers, digest reproduction against research_eval.evaluate, compare rules, refusals, frozen files, isolation."""
import ast
import re
import json
import os
import subprocess
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("GHOST_INTERNAL_SECRET", "x")

from model_pipeline.gie import research_cache as RC
from model_pipeline.gie import research_eval as RE
from model_pipeline.gie.m42 import fixtures as X
from model_pipeline.gie.m42 import frozen as FZ
from model_pipeline.gie.m42 import run_m42 as R
from model_pipeline.gie.m42 import pairs as PP
from model_pipeline.gie.m42 import scorers as SC
from model_pipeline.gie.m42 import vocab as V

PKG = os.path.dirname(os.path.abspath(__file__))
ROOT = FZ.ROOT
HOST = "h1"
B = 60


def factories(keys="ABCNDKL"):
    return [(k, (lambda k=k: X.SynScorer(k, k))) for k in keys]


def files(tmp, host=HOST, seed=1, base_sha="e1", eval_sha="e2", **kw):
    base, ev = X.make(seed=seed, n_base=3000, ben_blocks=120, ben_len=50, attack_runs=40, **kw)
    b, e = os.path.join(tmp, "b%s.jsonl" % base_sha), os.path.join(tmp, "e%s.jsonl" % eval_sha)
    X.write_cache(b, "baseline", host, "linux", base_sha, base)
    X.write_cache(e, "eval", host, "linux", eval_sha, ev)
    return b, e


def quiet(**extra):
    """Patch git so a test tree with uncommitted files does not decide the result; cleanliness is tested separately on throw-away repos."""
    return mock.patch.multiple(R, git_sha=lambda root=None: "a" * 40, git_clean=lambda root=None: True, **extra)


class Run(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.b, cls.e = files(cls.tmp)
        with quiet():
            cls.res = R.build(cls.b, cls.e, HOST, None, factories=factories(), B=B)

    def test_structure(self):
        r = self.res
        for k in ("schema", "study_version", "host", "platform", "input", "windows", "constants", "scorer_digests", "eligibility", "duplicates", "eligible", "pairs", "combination",
                  "features", "code_sha", "clean_worktree", "frozen_changed", "digest", "limits", "excluded", "not_run", "expect"):
            self.assertIn(k, r)
        self.assertEqual(r["platform"], "linux")
        self.assertEqual(r["frozen_changed"], [])
        self.assertEqual(r["constants"]["RESAMPLES"], 1000)

    def test_eligible_and_excluded_scorers(self):
        r = self.res
        self.assertNotIn("L", r["eligible"])            # label leak
        self.assertTrue(r["eligibility"]["L"]["suspicious_perfect_separation"])
        self.assertNotIn("N", r["eligible"])            # noise
        self.assertNotIn("K", r["eligible"])            # constant
        self.assertIn("D", r["duplicates"])
        self.assertNotIn("D", r["eligible"])
        self.assertTrue(set(r["eligible"]) <= {"A", "B", "C"})

    def test_pairs_only_among_eligible(self):
        r = self.res
        for p in r["pairs"]:
            self.assertIn(p["a"], r["eligible"])
            self.assertIn(p["b"], r["eligible"])
        self.assertEqual(len(r["pairs"]), len(r["eligible"]) * (len(r["eligible"]) - 1) // 2)

    def test_strongest_single_and_combination_selection(self):
        r = self.res
        best = max(r["eligible"], key=lambda n: r["eligibility"][n]["auroc"])
        self.assertEqual(r["strongest_single"], best)
        independent = [p for p in r["pairs"] if p["label"] == V.INDEPENDENT]
        self.assertEqual(len(r["combination"]), len(independent))
        for c in r["combination"]:
            self.assertEqual(c["single"], best)
            self.assertTrue(any([p["a"], p["b"]] == c["pair"] for p in independent))

    def test_combination_outcome_is_stated_and_gate_is_strict(self):
        r = self.res
        self.assertTrue(r["combination_outcome"].startswith(("no combination supported", "gate passed")))
        for c in r["combination"]:
            self.assertEqual(c["passes"], all(c["criteria"].values()))

    def test_score_digest_equals_research_eval_digest(self):
        bh, bw = RC.load(self.b)
        eh, ew = RC.load(self.e)
        for k in "AB":
            ours, _f, _c = SC.run_protocol(X.SynScorer(k, k), bw, ew)
            theirs = RE.evaluate(X.SynScorer(k, k), bw, ew, (20.0,), "blocks", boot=0)["score_digest"]
            self.assertEqual(ours["digest"], theirs)

    def test_fit_is_called_with_the_fit_blocks_only(self):
        bh, bw = RC.load(self.b)
        eh, ew = RC.load(self.e)
        c = X.FitScorer("A", "A")
        SC.run_protocol(c, bw, ew)
        self.assertEqual(c.fitted[1], len(bw))
        self.assertTrue(0 < c.fitted[0] < len(bw))

    def test_two_runs_reproduce(self):
        with quiet():
            again = R.build(self.b, self.e, HOST, None, factories=factories(), B=B)
        c = R.compare(json.loads(json.dumps(R.canon(self.res))), json.loads(json.dumps(R.canon(again))))
        self.assertTrue(c["reproducible"], c)
        self.assertEqual(set(c), {"same_input", "same_digest", "same_scorer_digests", "same_constants", "same_code_sha", "same_study_version", "both_worktrees_clean", "same_host", "reproducible"})

    def test_no_detection_claim_in_report(self):
        txt = R.render(self.res).lower()
        self.assertIn("not detection results", txt)
        for banned in ("detects attacks", "improves detection", "production-ready", "state of the art"):
            self.assertNotIn(banned, txt)
        self.assertIn("NOT RUN" if self.res["not_run"] else "EXCLUDED", R.render(self.res))


class Amendment(unittest.TestCase):
    """Post-hoc saturation amendment M4.2-A1 through the whole run (SYNTHETIC caches)."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.b, cls.e = files(cls.tmp)
        cls.real = PP.thresholds
        with quiet():
            cls.plain = R.build(cls.b, cls.e, HOST, None, factories=factories(), B=B)
            cls.sat = cls._build_with_saturated_B()
            cls.major = cls._build_with_majority_flagged_B()

    @classmethod
    def _build_with_saturated_B(cls):
        real = cls.real

        def fake(c, data, budgets=V.BUDGETS):
            out = real(c, data, budgets)
            if list(c) == [w["_syn"]["B"] for w in data.cal]:
                for n in budgets:
                    out[n]["threshold"] = -1e18
            return out

        with mock.patch.object(PP, "thresholds", fake):
            return R.build(cls.b, cls.e, HOST, None, factories=factories(), B=B)

    @classmethod
    def _build_with_majority_flagged_B(cls):
        """Scorer B flags its highest 60% of the benign windows at every budget (more than half, far below saturation)."""
        real = cls.real

        def fake(c, data, budgets=V.BUDGETS):
            out = real(c, data, budgets)
            if list(c) == [w["_syn"]["B"] for w in data.cal]:
                sc = sorted(data.ev[i]["_syn"]["B"] for i in data.benign)
                thr = sc[int(0.4 * len(sc))]
                for n in budgets:
                    out[n]["threshold"] = thr
            return out

        with mock.patch.object(PP, "thresholds", fake):
            return R.build(cls.b, cls.e, HOST, None, factories=factories(), B=B)

    def test_the_amendments_are_recorded_as_post_hoc_and_not_pre_registered(self):
        r = self.plain
        self.assertEqual(r["study_version"], "m42.study.v1-amend2")
        self.assertEqual(set(r["amendments"]), {"A1", "A2"})
        self.assertEqual(r["amendments"]["A1"]["id"], "M4.2-A1")
        self.assertEqual(r["amendments"]["A2"]["id"], "M4.2-A2")
        for k in ("A1", "A2"):
            self.assertIn("POST-HOC", r["amendments"][k]["status"])
            self.assertIn("not an originally pre-registered rule", r["amendments"][k]["status"])
        self.assertEqual(r["constants"]["SATURATION_SHARE"], 0.95)
        self.assertEqual(r["constants"]["INFORMATIVE_MAX_RATIO"], 2.0)
        self.assertTrue(any("POST-HOC" in x and "M4.2-A1" in x for x in r["limits"]))
        self.assertTrue(any("POST-HOC" in x and "M4.2-A2" in x for x in r["limits"]))
        self.assertTrue(any("DEPENDENT by |rho|" in x for x in r["limits"]))
        head = [x for x in R.render(r).splitlines() if x.startswith("study version")][0]
        self.assertIn("POST-HOC amendments, not pre-registered: A1", head)
        self.assertIn("A2", head)

    def test_flagged_table_covers_every_scorer_and_budget(self):
        r = self.plain
        self.assertEqual(set(r["flagged_benign"]), set(r["scorer_digests"]))
        for s, row in r["flagged_benign"].items():
            self.assertEqual(set(row), {str(n) for n in V.BUDGETS})
            for c in row.values():
                self.assertEqual(c["benign_windows"], r["windows"]["eval_benign"])
                self.assertAlmostEqual(c["fraction"], c["flagged"] / c["benign_windows"])

    def test_every_pair_carries_all_three_labels_and_the_change_list_matches(self):
        for r in (self.plain, self.sat, self.major):
            for p in r["pairs"]:
                self.assertIn("label_original", p)
                self.assertIn("label_a1", p)
                self.assertEqual(p["label_changed_by_amendment"], p["label"] != p["label_original"])
                self.assertEqual(p["label_changed_by_a2"], p["label"] != p["label_a1"])
            want = [{"a": p["a"], "b": p["b"], "original": p["label_original"], "a1": p["label_a1"], "amended": p["label"]}
                    for p in r["pairs"] if p["label"] != p["label_original"] or p["label"] != p["label_a1"]]
            self.assertEqual(r["amendment_changes"], want)

    def test_without_saturation_amended_labels_equal_original_labels(self):
        self.assertEqual(self.plain["amendment_changes"], [])
        self.assertTrue(all(p["label"] == p["label_original"] for p in self.plain["pairs"]))

    def test_a_saturated_scorer_loses_independence_and_is_not_gated(self):
        r = self.sat
        self.assertTrue(all(c["saturated"] for c in r["flagged_benign"]["B"].values()))
        self.assertFalse(any(c["saturated"] for c in r["flagged_benign"]["A"].values()))
        for p in r["pairs"]:
            if "B" in (p["a"], p["b"]) and p["label_original"] == V.INDEPENDENT:
                self.assertEqual(p["label_original"], V.INDEPENDENT)
                self.assertEqual(p["label"], V.INCONCLUSIVE)
        self.assertEqual({(x["a"], x["b"]) for x in r["amendment_changes"]}, {("A", "B"), ("B", "C")})
        for x in r["amendment_changes"]:
            self.assertEqual((x["original"], x["a1"], x["amended"]), (V.INDEPENDENT, V.INCONCLUSIVE, V.INCONCLUSIVE))
        self.assertFalse(any("B" in c["pair"] for c in r["combination"]))              # the gate only sees amended INDEPENDENT pairs
        self.assertEqual(r["combination"], [])

    def test_the_unaffected_pair_is_unchanged(self):
        ac_plain = next(p for p in self.plain["pairs"] if (p["a"], p["b"]) == ("A", "C"))
        ac_sat = next(p for p in self.sat["pairs"] if (p["a"], p["b"]) == ("A", "C"))
        self.assertEqual(ac_plain["label"], ac_sat["label"])
        self.assertEqual(ac_sat["label"], ac_sat["label_original"])

    def test_the_digest_changes_with_the_amendment_output(self):
        self.assertNotEqual(self.plain["digest"], self.sat["digest"])

    def test_the_two_study_versions_are_not_a_reproduction(self):
        old = json.loads(json.dumps(self.plain))
        old["study_version"] = "m42.study.v1"
        self.assertFalse(R.compare(old, json.loads(json.dumps(self.plain)))["reproducible"])

    def test_render_reports_the_amendments_the_flagged_table_and_all_labels(self):
        t = R.render(self.sat)
        self.assertIn("POST-HOC amendments, not pre-registered: A1", t)
        self.assertIn("BENIGN EVALUATION WINDOWS FLAGGED", t)
        self.assertIn("SATURATED", t)
        self.assertIn("[cal ", t)                                   # calibration alert rate beside the evaluation count
        self.assertIn("(v1 INDEPENDENT, A1 INCONCLUSIVE)", t)
        self.assertIn("UNINFORMATIVE [saturated]", t)
        self.assertIn("max attainable ratio", t)
        m = R.render(self.major)
        self.assertIn("UNINFORMATIVE [low_power]", m)
        self.assertIn("(v1 INDEPENDENT, A1 INDEPENDENT)", m)
        self.assertIn("MAJORITY", m)

    # ---- amendment A2 (ratio power) through the whole run
    def test_a_majority_flagged_scorer_is_independent_under_a1_and_inconclusive_under_a2(self):
        r = self.major
        for key in (("A", "B"), ("B", "C")):
            p = next(p for p in r["pairs"] if (p["a"], p["b"]) == key)
            self.assertEqual((p["label_original"], p["label_a1"], p["label"]), (V.INDEPENDENT, V.INDEPENDENT, V.INCONCLUSIVE), key)
            self.assertTrue(p["label_changed_by_amendment"])
            self.assertTrue(p["label_changed_by_a2"])
            for c in p["co_alert"].values():
                self.assertEqual(c["uninformative_reason"], "low_power")
                self.assertLess(c["max_attainable_ratio"], 2.0)
        self.assertEqual({(x["a"], x["b"]) for x in r["amendment_changes"]}, {("A", "B"), ("B", "C")})
        self.assertFalse(any("B" in c["pair"] for c in r["combination"]))
        self.assertTrue(all(c["majority_flagged"] and not c["saturated"] for c in r["flagged_benign"]["B"].values()))
        ac = next(p for p in r["pairs"] if (p["a"], p["b"]) == ("A", "C"))
        self.assertEqual((ac["label_original"], ac["label_a1"], ac["label"]), (V.DEPENDENT,) * 3)

    def test_the_result_digest_covers_the_flagged_table(self):
        self.assertIn("flagged_benign", R.DIGEST_KEYS)
        r = self.plain
        self.assertEqual(r["digest"], R.result_digest(R.digest_core(r)))
        altered = json.loads(json.dumps(r))
        altered["flagged_benign"]["A"]["200.0"]["flagged"] += 1
        self.assertNotEqual(R.result_digest(R.digest_core(altered)), r["digest"])

    def test_the_result_digest_covers_every_listed_part_and_the_per_row_fields(self):
        r = self.plain
        self.assertEqual(set(R.digest_core(r)), set(R.DIGEST_KEYS))
        altered = json.loads(json.dumps(r))
        altered["pairs"][0]["co_alert"]["200.0"]["max_attainable_ratio"] = 1.0
        self.assertNotEqual(R.result_digest(R.digest_core(altered)), r["digest"])
        altered = json.loads(json.dumps(r))
        altered["flagged_benign"]["A"]["200.0"]["non_finite"] = 5
        self.assertNotEqual(R.result_digest(R.digest_core(altered)), r["digest"])
        altered = json.loads(json.dumps(r))
        altered["flagged_benign"]["A"]["200.0"]["calibration_alerts_per_day"] = 1.0
        self.assertNotEqual(R.result_digest(R.digest_core(altered)), r["digest"])

    def test_study_versions_are_not_a_reproduction_of_each_other(self):
        for old in ("m42.study.v1", V.A1_STUDY_VERSION):
            a = json.loads(json.dumps(self.plain))
            a["study_version"] = old
            c = R.compare(a, json.loads(json.dumps(self.plain)))
            self.assertFalse(c["same_study_version"])
            self.assertFalse(c["reproducible"])

    def test_the_constants_that_define_the_amendments_are_compared(self):
        for k in ("SATURATION_SHARE", "INFORMATIVE_MAX_RATIO"):
            a = json.loads(json.dumps(self.plain))
            a["constants"][k] = 0.5
            self.assertFalse(R.compare(a, json.loads(json.dumps(self.plain)))["reproducible"], k)

    def test_non_finite_scores_are_reported_through_the_whole_run(self):
        class NanScorer(X.SynScorer):
            def score_windows(self, windows):
                return [float("nan") if i % 10 == 0 else w["_syn"][self.key] for i, w in enumerate(windows)]

        f = factories("AB") + [("M", lambda: NanScorer("M", "A"))]
        with quiet():
            r = R.build(self.b, self.e, HOST, None, factories=f, B=B)
        tab = r["flagged_benign"]["M"]["200.0"]
        self.assertGreater(tab["non_finite"], 0)
        self.assertEqual(tab["scored"], tab["benign_windows"] - tab["non_finite"])
        self.assertEqual(r["flagged_benign"]["A"]["200.0"]["non_finite"], 0)
        for p in r["pairs"]:
            want = {"a": r["flagged_benign"][p["a"]]["200.0"]["non_finite"], "b": r["flagged_benign"][p["b"]]["200.0"]["non_finite"]}
            self.assertEqual(p["non_finite_benign"], want)
        self.assertIn("non-finite", R.render(r))


class Compare(unittest.TestCase):
    def base(self):
        return {"input": {"base_cache": {"sha256": "a"}, "eval_cache": {"sha256": "b"}}, "digest": "d", "scorer_digests": {"x": "1"}, "constants": {"SEED": 1}, "code_sha": "c" * 40,
                "study_version": "s1", "clean_worktree": True, "host": "h"}

    def check(self, change, key):
        a, b = self.base(), self.base()
        change(b)
        c = R.compare(a, b)
        self.assertFalse(c["reproducible"], key)
        self.assertFalse(c[key], key)

    def test_identical_is_reproducible(self):
        self.assertTrue(R.compare(self.base(), self.base())["reproducible"])

    def test_each_condition_is_required(self):
        self.check(lambda d: d["input"]["base_cache"].update(sha256="z"), "same_input")
        self.check(lambda d: d["input"]["eval_cache"].update(sha256="z"), "same_input")
        self.check(lambda d: d.update(digest="z"), "same_digest")
        self.check(lambda d: d.update(scorer_digests={"x": "2"}), "same_scorer_digests")
        self.check(lambda d: d.update(constants={"SEED": 2}), "same_constants")
        self.check(lambda d: d.update(code_sha="d" * 40), "same_code_sha")
        self.check(lambda d: d.update(study_version="s2"), "same_study_version")
        self.check(lambda d: d.update(clean_worktree=False), "both_worktrees_clean")
        self.check(lambda d: d.update(host="other"), "same_host")

    def test_missing_or_empty_values_are_not_reproducible(self):
        for key in ("code_sha", "study_version", "host"):
            for v in ("", None, 5, ["h"]):
                a, b = self.base(), self.base()
                a[key], b[key] = v, v
                self.assertFalse(R.compare(a, b)["reproducible"], (key, v))
        a, b = self.base(), self.base()
        a["input"]["base_cache"]["sha256"] = b["input"]["base_cache"]["sha256"] = None
        self.assertFalse(R.compare(a, b)["reproducible"])
        a, b = self.base(), self.base()
        a["clean_worktree"] = b["clean_worktree"] = "yes"
        self.assertFalse(R.compare(a, b)["reproducible"])

    def test_two_different_input_files_with_identical_results_are_not_a_reproduction(self):
        tmp = tempfile.mkdtemp()
        b1, e1 = files(tmp, base_sha="e1", eval_sha="e2")
        b2 = os.path.join(tmp, "copy_b.jsonl")
        with open(b1) as fh, open(b2, "w") as out:
            out.write(fh.read().replace('"sha256": "e1"', '"sha256": "e9"', 1))       # a different file with the same windows
        with quiet():
            r1 = R.build(b1, e1, HOST, None, factories=factories("AB"), B=B)
            r2 = R.build(b2, e1, HOST, None, factories=factories("AB"), B=B)
        self.assertEqual(r1["digest"], r2["digest"])
        c = R.compare(json.loads(json.dumps(R.canon(r1))), json.loads(json.dumps(R.canon(r2))))
        self.assertFalse(c["same_input"])
        self.assertFalse(c["reproducible"])


class Refusals(unittest.TestCase):
    def test_host_selector_must_match(self):
        tmp = tempfile.mkdtemp()
        b, e = files(tmp)
        with self.assertRaises(R.Refused):
            R.build(b, e, "other-host", None, factories=factories("AB"), B=B)

    def test_same_events_file_for_both_caches_is_refused(self):
        tmp = tempfile.mkdtemp()
        b, e = files(tmp, base_sha="e1", eval_sha="e1")
        with self.assertRaises(R.Refused):
            R.build(b, e, HOST, None, factories=factories("AB"), B=B)

    def test_platforms_are_not_pooled(self):
        tmp = tempfile.mkdtemp()
        base, ev = X.make()
        b, e = os.path.join(tmp, "b.jsonl"), os.path.join(tmp, "e.jsonl")
        X.write_cache(b, "baseline", HOST, "linux", "e1", base)
        X.write_cache(e, "eval", HOST, "windows", "e2", ev)
        with self.assertRaises(R.Refused):
            R.build(b, e, HOST, None, factories=factories("AB"), B=B)

    def test_a_test_split_window_is_refused_by_the_loader(self):
        tmp = tempfile.mkdtemp()
        base, ev = X.make()
        ev[0]["split"] = "test"
        b, e = os.path.join(tmp, "b.jsonl"), os.path.join(tmp, "e.jsonl")
        X.write_cache(b, "baseline", HOST, "linux", "e1", base)
        X.write_cache(e, "eval", HOST, "linux", "e2", ev)
        with self.assertRaises(RC.CacheError):
            R.build(b, e, HOST, None, factories=factories("AB"), B=B)

    def test_a_scorer_that_cannot_run_is_reported_not_replaced(self):
        tmp = tempfile.mkdtemp()
        b, e = files(tmp)

        def broken():
            raise ImportError("no such module")
        with quiet():
            r = R.build(b, e, HOST, None, factories=factories("AB") + [("broken", broken)], B=B)
        self.assertEqual([x["name"] for x in r["not_run"]], ["broken"])
        self.assertNotIn("broken", r["scorer_digests"])
        self.assertNotIn("broken", r["eligibility"])

    def test_fewer_than_two_eligible_scorers_gives_no_pairs_and_no_combination(self):
        tmp = tempfile.mkdtemp()
        b, e = files(tmp)
        with quiet():
            r = R.build(b, e, HOST, None, factories=factories("NK"), B=B)
        self.assertEqual(r["pairs"], [])
        self.assertEqual(r["combination"], [])
        self.assertTrue(r["combination_outcome"].startswith("no combination supported"))

    def test_no_scorer_runs_at_all(self):
        tmp = tempfile.mkdtemp()
        b, e = files(tmp)
        with quiet():
            r = R.build(b, e, HOST, None, factories=[], B=B)
        self.assertEqual(r["eligible"], [])
        self.assertIn("features", r)

    def test_expected_digest_check(self):
        tmp = tempfile.mkdtemp()
        b, e = files(tmp)
        with quiet():
            r0 = R.build(b, e, HOST, None, factories=factories("AB"), B=B)
            ok = R.build(b, e, HOST, None, expect=X.expected_doc(r0["scorer_digests"], HOST), factories=factories("AB"), B=B)
            bad = R.build(b, e, HOST, None, expect=X.expected_doc({"A": "0000000000000000", "Z": "1111111111111111"}, HOST), factories=factories("AB"), B=B)
        self.assertEqual(ok["expect"]["mismatch"], [])
        self.assertEqual(sorted(ok["expect"]["checked"]), ["A", "B"])
        self.assertEqual(len(bad["expect"]["mismatch"]), 2)
        self.assertIn("NOT CHECKED", R.render(r0))


class Main(unittest.TestCase):
    def run_main(self, tmp, extra=(), out="run1"):
        b, e = files(tmp)
        args = ["--host", HOST, "--base-cache", b, "--eval-cache", e, "--out", os.path.join(tmp, out)] + list(extra)
        return b, e, args

    def test_writes_outputs_refuses_overwrite_and_never_touches_inputs(self):
        tmp = tempfile.mkdtemp()
        b, e, args = self.run_main(tmp)
        before = (RC.file_sha256(b), RC.file_sha256(e))
        with quiet(), mock.patch.object(R.SC, "default_factories", lambda m: factories("AB")), mock.patch.object(R.SC, "default_seed_families", lambda: []), mock.patch.object(R.V, "RESAMPLES", B), mock.patch("builtins.print"):
            self.assertEqual(R.main(args), 0)
            self.assertTrue(os.path.exists(os.path.join(tmp, "run1.json")))
            self.assertTrue(os.path.exists(os.path.join(tmp, "run1.txt")))
            first = open(os.path.join(tmp, "run1.json")).read()
            self.assertEqual(R.main(args), 2)
            self.assertEqual(open(os.path.join(tmp, "run1.json")).read(), first)
        self.assertEqual(before, (RC.file_sha256(b), RC.file_sha256(e)))

    def test_cli_compare_exit_codes(self):
        tmp = tempfile.mkdtemp()
        a, b = self.base_json(tmp, "a.json", "h"), self.base_json(tmp, "b.json", "h")
        c = self.base_json(tmp, "c.json", "other")
        with mock.patch("builtins.print"):
            self.assertEqual(R.main(["--compare", a, b]), 0)
            self.assertEqual(R.main(["--compare", a, c]), 4)

    def base_json(self, tmp, name, host):
        d = Compare().base()
        d["host"] = host
        p = os.path.join(tmp, name)
        json.dump(d, open(p, "w"))
        return p

    def test_existing_output_is_refused_before_any_work(self):
        tmp = tempfile.mkdtemp()
        _b, _e, args = self.run_main(tmp)
        open(os.path.join(tmp, "run1.txt"), "w").write("old")
        with mock.patch.object(R, "build", side_effect=AssertionError("must not run")), mock.patch("builtins.print"), mock.patch("sys.stderr"):
            self.assertEqual(R.main(args), 2)
        self.assertEqual(open(os.path.join(tmp, "run1.txt")).read(), "old")

    def test_frozen_change_before_the_run_stops_before_any_work(self):
        tmp = tempfile.mkdtemp()
        _b, _e, args = self.run_main(tmp)
        with mock.patch.object(FZ, "check", lambda: ["detection/rules.py"]), mock.patch.object(R, "build", side_effect=AssertionError("must not run")), \
                mock.patch("builtins.print"), mock.patch("sys.stderr"):
            self.assertEqual(R.main(args), 3)

    def test_frozen_change_during_the_run_writes_nothing_and_exits_3(self):
        tmp = tempfile.mkdtemp()
        _b, _e, args = self.run_main(tmp)
        fake = {"frozen_changed": ["detection/rules.py"], "expect": {"mismatch": []}}
        with mock.patch.object(FZ, "check", lambda: []), mock.patch.object(R, "build", return_value=fake), mock.patch("builtins.print"), mock.patch("sys.stderr"):
            self.assertEqual(R.main(args), 3)
        self.assertFalse(os.path.exists(os.path.join(tmp, "run1.json")))

    def test_only_independent_pairs_are_combined(self):
        for label, expected_calls in ((V.INDEPENDENT, True), (V.INCONCLUSIVE, False), (V.DEPENDENT, False)):
            tmp = tempfile.mkdtemp()
            b, e = files(tmp)
            with quiet(), mock.patch.object(PP.S, "label_pair", return_value=label), mock.patch.object(R.FU, "gate", return_value={"pair": ["x", "y"], "passes": False}) as g:
                R.build(b, e, HOST, None, factories=factories("AB"), B=B)
            self.assertEqual(g.called, expected_calls, label)

    def test_scorers_are_scored_in_the_research_eval_order(self):
        order = []

        class Rec(X.SynScorer):
            def score_windows(self, windows):
                order.append(len(windows))
                return super().score_windows(windows)
        base, ev = X.make(seed=1, n_base=300, ben_blocks=20, attack_runs=8)
        SC.run_protocol(Rec("A", "A"), base, ev, "blocks")
        self.assertEqual(len(order), 3)
        self.assertEqual(order[2], len(ev))                # evaluation windows are scored last

    def test_frozen_change_fails_the_run_with_exit_3(self):
        tmp = tempfile.mkdtemp()
        _b, _e, args = self.run_main(tmp)
        with mock.patch.object(FZ, "check", lambda: ["detection/rules.py"]), mock.patch("builtins.print"), mock.patch("sys.stderr"):
            self.assertEqual(R.main(args), 3)
        self.assertFalse(os.path.exists(os.path.join(tmp, "run1.json")))

    def test_host_mismatch_exit_6_and_expect_mismatch_exit_5(self):
        tmp = tempfile.mkdtemp()
        b, e, args = self.run_main(tmp)
        bad = args[:1] + ["wrong"] + args[2:]
        with quiet(), mock.patch.object(R.SC, "default_factories", lambda m: factories("AB")), mock.patch.object(R.SC, "default_seed_families", lambda: []), mock.patch.object(R.V, "RESAMPLES", B), mock.patch("builtins.print"), mock.patch("sys.stderr"):
            self.assertEqual(R.main(bad), 6)
            ex = os.path.join(tmp, "exp.json")
            json.dump(X.expected_doc({"A": "0" * 16}, HOST), open(ex, "w"))
            self.assertEqual(R.main(args + ["--expect", ex]), 5)
            self.assertTrue(os.path.exists(os.path.join(tmp, "run1.json")))        # the result is kept even when the expected digest differs

    def test_constants_are_not_command_line_options(self):
        with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
            R.main(["--resamples", "5"])


class GitClean(unittest.TestCase):
    def git(self, d, *args):
        subprocess.run(["git", "-C", d, "-c", "user.email=t@example.invalid", "-c", "user.name=t", "-c", "commit.gpgsign=false"] + list(args), check=True, capture_output=True, timeout=60)

    def repo(self):
        d = tempfile.mkdtemp()
        subprocess.run(["git", "init", "-q", d], check=True, capture_output=True, timeout=60)
        with open(os.path.join(d, "a.txt"), "w") as fh:
            fh.write("one\n")
        self.git(d, "add", "a.txt")
        self.git(d, "commit", "-q", "-m", "first")
        return d

    def test_clean_modified_staged_untracked(self):
        d = self.repo()
        self.assertIs(R.git_clean(d), True)
        with open(os.path.join(d, "a.txt"), "a") as fh:
            fh.write("two\n")
        self.assertIs(R.git_clean(d), False)
        self.git(d, "add", "a.txt")
        self.assertIs(R.git_clean(d), False)
        self.git(d, "commit", "-q", "-m", "second")
        self.assertIs(R.git_clean(d), True)
        with open(os.path.join(d, "new.py"), "w") as fh:
            fh.write("x = 1\n")
        self.assertIs(R.git_clean(d), False)

    def test_not_a_checkout_or_missing_directory_is_not_clean(self):
        self.assertIs(R.git_clean(tempfile.mkdtemp()), False)
        self.assertIs(R.git_clean(os.path.join(tempfile.mkdtemp(), "nope")), False)

    def test_failing_git_is_not_clean_and_sha_is_none(self):
        with mock.patch.object(R.subprocess, "run", side_effect=OSError("no git")):
            self.assertIs(R.git_clean(), False)
            self.assertIsNone(R.git_sha())
        bad = mock.Mock(returncode=128, stdout="", stderr="fatal")
        with mock.patch.object(R.subprocess, "run", return_value=bad):
            self.assertIs(R.git_clean(), False)
            self.assertIsNone(R.git_sha())

    def test_the_check_does_not_change_the_tree(self):
        d = self.repo()
        before = subprocess.run(["git", "-C", d, "status", "--porcelain"], capture_output=True, text=True).stdout
        R.git_clean(d)
        R.git_clean(d)
        self.assertEqual(before, subprocess.run(["git", "-C", d, "status", "--porcelain"], capture_output=True, text=True).stdout)


class Frozen(unittest.TestCase):
    def test_table_matches_disk(self):
        self.assertEqual(FZ.check(), [])
        self.assertGreaterEqual(len(FZ.FROZEN), 26)

    def test_a_changed_file_is_detected(self):
        real = FZ.hashes()
        real["detection/rules.py"] = "0" * 64
        with mock.patch.object(FZ, "hashes", lambda: real):
            self.assertEqual(FZ.check(), ["detection/rules.py"])


class SeedProtocol(unittest.TestCase):
    """Seeded scorers: every seed is evaluated, seeds enter pairs as an all-seed mean, each seed is substituted as a stability check. SYNTHETIC data."""
    SEEDS = (1, 2, 3, 4)

    @classmethod
    def fam(cls, key="A", name="fam", fail=()):
        def mk(s):
            def f():
                if s in fail:
                    raise RuntimeError("seed %d broken" % s)
                return X.SeedScorer("%s_seed%d" % (name, s), key, s)
            return f
        return (name, [(s, "%s_seed%d" % (name, s), mk(s)) for s in cls.SEEDS])

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.b, self.e = files(self.tmp)

    def build(self, fams, plain="B", **kw):
        with quiet():
            return R.build(self.b, self.e, HOST, None, factories=factories(plain), seed_families=fams, B=B, **kw)

    def test_every_seed_is_evaluated_and_reported(self):
        r = self.build([self.fam()])
        tab = r["seed_table"]["fam"]
        self.assertEqual(sorted(e["seed"] for e in tab.values()), list(self.SEEDS))
        for lab in tab:
            self.assertIn(lab, r["scorer_digests"])          # published-comparable digests are per member
        self.assertIn("fam_mean_of_4_seeds", r["ensemble_digests"])
        self.assertNotIn("fam_mean_of_4_seeds", r["scorer_digests"])
        self.assertIn("fam_mean_of_4_seeds", r["eligibility"])
        for lab in tab:
            self.assertNotIn(lab, r["eligibility"])           # members are in the seed table, not separate pair candidates

    def test_ensemble_is_the_mean_over_all_seeds_and_propagates_nan(self):
        m = [{"name": "a", "cal": [1.0, 2.0], "fit": [3.0], "ev": [4.0, float("nan")]}, {"name": "b", "cal": [3.0, 4.0], "fit": [5.0], "ev": [6.0, 1.0]}]
        e = SC.mean_scores(m)
        self.assertEqual(e["cal"], [2.0, 3.0])
        self.assertEqual(e["fit"], [4.0])
        self.assertEqual(e["ev"][0], 5.0)
        self.assertTrue(e["ev"][1] != e["ev"][1])            # NaN stays NaN: missing is not zero
        self.assertEqual(e["digest"], SC.score_digest(e["cal"], e["fit"], e["ev"]))
        self.assertEqual(SC.ensemble_label("f", 10), "f_mean_of_10_seeds")

    def test_ensemble_is_a_mean_not_a_median(self):
        m = [{"name": n, "cal": [v], "fit": [v], "ev": [v]} for n, v in (("a", 0.0), ("b", 0.0), ("c", 9.0))]
        e = SC.mean_scores(m)
        self.assertEqual(e["ev"], [3.0])

    def test_stability_substitutes_each_seed_member_not_the_ensemble(self):
        seen = []

        def fake(a, b, data, cal, ev, B):
            seen.append((a, b, ev[a] is members["fam"][a]["ev"] if a in members["fam"] else None))
            return {"label": V.INDEPENDENT}
        members = {"fam": {"fam_seed%d" % s: {"seed": s, "ev": [float(s)], "cal": [float(s)]} for s in (1, 2, 3)}}
        scores = {"ens": {"family": "fam"}, "other": {}}
        pair = {"a": "ens", "b": "other"}
        with mock.patch.object(PP, "pair_analysis", fake):
            out = R._stability(pair, members, scores, {"ens": [0.0], "other": [0.0]}, {"ens": [0.0], "other": [0.0]}, None, 5)
        self.assertEqual(sorted(x[0] for x in seen), ["fam_seed1", "fam_seed2", "fam_seed3"])
        self.assertTrue(all(x[1] == "other" and x[2] for x in seen))
        self.assertTrue(out["stable"])

    def test_a_failed_seed_blocks_the_ensemble_and_is_reported(self):
        r = self.build([self.fam(fail=(3,))])
        self.assertNotIn("fam_mean_of_4_seeds", r["eligibility"])
        names = [n["name"] for n in r["not_run"]]
        self.assertIn("fam_seed3", names)
        self.assertIn("fam_mean_of_4_seeds", names)
        self.assertEqual(len(r["seed_table"]["fam"]), 3)     # the other seeds are still reported
        self.assertNotIn("fam_seed3", r["scorer_digests"])

    def test_seed_stability_is_computed_for_independent_pairs_and_gate_runs_when_stable(self):
        r = self.build([self.fam("A")], plain="B")
        p = next(x for x in r["pairs"] if "fam_mean_of_4_seeds" in (x["a"], x["b"]))
        if p["label"] == V.INDEPENDENT:
            self.assertEqual(len(p["seed_stability"]["members"]), len(self.SEEDS))
            self.assertEqual(sorted(m["seed"] for m in p["seed_stability"]["members"]), list(self.SEEDS))
            self.assertTrue(all("label" in m for m in p["seed_stability"]["members"]))
        self.assertEqual(sum(1 for x in r["pairs"] if "seed_stability" in x), sum(1 for x in r["pairs"] if x["label"] == V.INDEPENDENT))

    def test_seed_unstable_pair_is_not_gated(self):
        real = PP.pair_analysis
        calls = {"gate": 0}

        def fake(a, b, *args, **kw):
            p = real(a, b, *args, **kw)
            if "_seed" in a:                                  # a substituted seed member
                p = dict(p, label=V.DEPENDENT)
            return p
        with mock.patch.object(PP, "pair_analysis", fake), mock.patch.object(R.FU, "gate", side_effect=lambda *a, **k: calls.__setitem__("gate", calls["gate"] + 1)), \
                mock.patch.object(R.S if hasattr(R, "S") else PP.S, "label_pair", return_value=V.INDEPENDENT):
            r = self.build([self.fam("A")], plain="B")
        unstable = [c for c in r["combination"] if c.get("seed_stable") is False]
        self.assertTrue(unstable)
        for c in unstable:
            self.assertFalse(c["passes"])
            self.assertIn("not seed-robust", c["note"])
        self.assertEqual(calls["gate"], 0)
        self.assertEqual(r["combination_outcome"].split(":")[0], "no combination supported")

    def test_protocol_constants_match_the_recorded_runs(self):
        from model_pipeline.gie import candidates as C
        from model_pipeline.gie import snn_controls as SN
        self.assertEqual(V.FOREST_SEEDS, tuple(C.IF_SEEDS))
        self.assertEqual(V.SNN_SEEDS, tuple(SN.SEEDS))
        self.assertEqual(len(V.SNN_SEEDS), 10)

    def test_default_seed_families_cover_all_seeds_with_recorded_names(self):
        fams = dict(SC.default_seed_families())
        self.assertEqual(set(fams), {"e2_isolation_forest_v5", "e2_isolation_forest_v1", "e3_snn"})
        self.assertEqual([s for s, _l, _m in fams["e2_isolation_forest_v5"]], list(V.FOREST_SEEDS))
        self.assertEqual([s for s, _l, _m in fams["e3_snn"]], list(V.SNN_SEEDS))
        self.assertEqual(fams["e2_isolation_forest_v1"][0][1], "e2_isolation_forest_v1_seed42")
        self.assertEqual(fams["e3_snn"][1][1], "e3_snn_seed11")
        names = [n for n, _m in SC.default_factories("m")]
        self.assertEqual(names, ["e1_mahalanobis_v5", "e1_robust_covariance_v5", "e1_ewma_mahalanobis_v5", "e0b_live_replay_blend", "e0b_live_replay_ewma", "e3_mahalanobis", "e3_ewma_mahalanobis"])

    def test_no_seed_is_selected_the_pair_uses_the_ensemble_only(self):
        r = self.build([self.fam("A")], plain="B")
        for p in r["pairs"]:
            for side in (p["a"], p["b"]):
                self.assertIsNone(re.search(r"_seed\d+$", side))

    def test_compare_requires_equal_ensemble_digests(self):
        r = self.build([self.fam("A")], plain="B")
        other = json.loads(json.dumps(r, default=str))
        other["ensemble_digests"]["fam_mean_of_4_seeds"] = "0" * 16
        self.assertFalse(R.compare(r, other)["same_scorer_digests"])


class Isolation(unittest.TestCase):
    def pkg_files(self):
        return [os.path.join(PKG, n) for n in sorted(os.listdir(PKG)) if n.endswith(".py")]

    def test_package_names_no_candidate_package(self):
        for needle in ("m41" + t for t in "bcde"):
            for p in self.pkg_files():
                self.assertNotIn(needle, open(p).read(), os.path.basename(p))
        for p in self.pkg_files():
            self.assertNotIn("m4" + "3", open(p).read().lower(), os.path.basename(p))

    def test_imports_are_standard_library_numpy_and_frozen_research_modules(self):
        allowed_abs = {"__future__", "argparse", "ast", "bisect", "collections", "fractions", "hashlib", "importlib", "json", "math", "os", "subprocess", "sys", "tempfile", "unittest", "numpy",
                       "model_pipeline", "random", "sklearn", "re"}
        research = {"family_eval", "research_cache", "research_eval", "candidates", "snn_controls"}
        for p in self.pkg_files():
            is_test = os.path.basename(p).startswith("test_") or os.path.basename(p) == "mutation_check.py"
            for n in ast.walk(ast.parse(open(p).read())):
                if isinstance(n, ast.Import):
                    for a in n.names:
                        self.assertIn(a.name.split(".")[0], allowed_abs, (p, a.name))
                elif isinstance(n, ast.ImportFrom):
                    if n.level == 0:
                        top = (n.module or "").split(".")[0]
                        self.assertIn(top, allowed_abs, (p, n.module))
                        if top == "model_pipeline":
                            self.assertTrue(is_test, p)
                            self.assertTrue((n.module or "").startswith("model_pipeline.gie"), (p, n.module))
                            if n.module == "model_pipeline.gie":
                                self.assertTrue({a.name for a in n.names} <= research | {"m42"}, (p, [a.name for a in n.names]))
                    elif n.level == 2:
                        if n.module is None:
                            self.assertTrue({a.name for a in n.names} <= research, (p, [a.name for a in n.names]))
                        else:
                            self.assertIn(n.module, research, (p, n.module))
                    else:
                        self.assertEqual(n.level, 1, p)

    def test_no_other_file_mentions_this_package(self):
        needle = "m4" + "2"
        exts = (".py", ".md", ".yml", ".yaml", ".sh", ".toml", ".txt", ".ini", ".cfg", ".rs", ".c", ".h")
        out = subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True, timeout=60)
        names = [os.path.join(ROOT, x) for x in out.stdout.splitlines()] if out.returncode == 0 and out.stdout.strip() else []
        for p in names:
            if p.startswith(PKG + os.sep) or not p.endswith(exts) or not os.path.isfile(p) or os.path.getsize(p) > 3_000_000:
                continue
            with open(p, errors="ignore") as fh:
                self.assertNotIn(needle, fh.read().lower(), os.path.relpath(p, ROOT))

    def test_the_package_never_opens_a_file_for_writing_except_its_run_outputs(self):
        for p in self.pkg_files():
            base = os.path.basename(p)
            if base.startswith("test_") or base in ("mutation_check.py", "fixtures.py"):
                continue
            for n in ast.walk(ast.parse(open(p).read())):
                if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "open" and len(n.args) > 1 and isinstance(n.args[1], ast.Constant) and "w" in str(n.args[1].value):
                    self.fail((base, "opens a file for writing"))
                if isinstance(n, ast.Call) and getattr(getattr(n.func, "value", None), "id", "") == "os" and getattr(n.func, "attr", "") == "open":
                    self.assertIn(base, ("run_m42.py", "expected_digests.py"))

    def test_no_network_or_live_store_access(self):
        for p in self.pkg_files():
            if os.path.basename(p) in ("test_run.py", "mutation_check.py"):
                continue
            text = open(p).read().lower()
            for banned in ("socket", "requests", "urllib", "clickhouse", "kafka", "ghostlab_cache"):
                self.assertNotIn(banned, text, (os.path.basename(p), banned))


if __name__ == "__main__":
    unittest.main()
