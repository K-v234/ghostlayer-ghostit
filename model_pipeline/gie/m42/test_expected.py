"""expected_digests.py and its use by run_m42. The 'recorded reports' here are SYNTHETIC files with placeholder digests: they only exercise the reading and the provenance."""
import json
import os
import tempfile
import unittest
from unittest import mock

from model_pipeline.gie import research_cache as RC
from model_pipeline.gie.m42 import expected_digests as ED
from model_pipeline.gie.m42 import fixtures as X
from model_pipeline.gie.m42 import run_m42 as R
from model_pipeline.gie.m42 import vocab as V

HOST = "syn-host"


def report(tmp, name, doc):
    p = os.path.join(tmp, name)
    with open(p, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
    return p


def e_doc(exp, names, split="blocks", host=HOST, platform="linux", digest="%016x"):
    return {"experiment": exp, "host": host, "platform": platform,
            "results": [{"candidate": {"name": n}, "score_digest": digest % (i + 1), "baseline_split": split} for i, n in enumerate(names)]}


def e3_doc(host=HOST, platform="linux", split="blocks"):
    return {"experiment": "e3", "host": host, "platform": platform, "provenance": ({"baseline_split": split} if split else {}),
            "variants": {"snn": {"per_seed": [{"seed": 7, "digest": "a" * 16}, {"seed": 11, "digest": "b" * 16}]}, "zero_rec": {"per_seed": [{"seed": 7, "digest": "c" * 16}]}},
            "baselines": {"mahalanobis": {"digest": "d" * 16}, "ewma_mahalanobis": {"digest": "e" * 16}}}


class Extract(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def test_digests_are_copied_verbatim_with_provenance(self):
        p1 = report(self.tmp, "e1.json", e_doc("e1", ["e1_mahalanobis_v5", "e1_robust_covariance_v5"]))
        p3 = report(self.tmp, "e3.json", e3_doc())
        d = ED.extract({"e1": p1, "e3": p3})
        self.assertEqual(d["schema"], ED.SCHEMA)
        self.assertEqual(d["digests"]["e1_mahalanobis_v5"], "%016x" % 1)
        self.assertEqual(d["digests"]["e1_robust_covariance_v5"], "%016x" % 2)
        self.assertEqual(d["digests"]["e3_snn_seed7"], "a" * 16)
        self.assertEqual(d["digests"]["e3_snn_seed11"], "b" * 16)
        self.assertEqual(d["digests"]["e3_mahalanobis"], "d" * 16)
        self.assertEqual(d["digests"]["e3_ewma_mahalanobis"], "e" * 16)
        self.assertNotIn("e3_zero_rec_seed7", d["digests"])          # memory ablations are not m42 scorers
        pr = d["provenance"]["e1_mahalanobis_v5"]
        self.assertEqual(pr["source_file"], "e1.json")
        self.assertEqual(pr["source_sha256"], RC.file_sha256(p1))
        self.assertEqual(pr["json_path"], "results[0].score_digest")
        self.assertEqual((pr["host"], pr["platform"], pr["experiment"], pr["baseline_split"]), (HOST, "linux", "e1", "blocks"))
        self.assertEqual(d["digests"].keys(), d["provenance"].keys())
        self.assertEqual((d["host"], d["platform"]), (HOST, "linux"))

    def test_a_different_split_is_not_comparable_and_not_used(self):
        p = report(self.tmp, "e2.json", e_doc("e2", ["e2_isolation_forest_v5_seed42"], split="halves"))
        d = ED.extract({"e2": p})
        self.assertEqual(d["digests"], {})
        self.assertEqual(d["not_comparable"][0]["scorer"], "e2_isolation_forest_v5_seed42")
        self.assertIn("halves", d["not_comparable"][0]["reason"])

    def test_missing_or_invalid_host_or_platform_is_not_verified(self):
        for k, v in (("host", None), ("host", ""), ("platform", None), ("platform", 7)):
            doc = e_doc("e1", ["x"])
            doc[k] = v
            p = report(self.tmp, "m_%s_%s.json" % (k, v), doc)
            d = ED.extract({"e1": p})
            self.assertEqual(d["digests"], {}, (k, v))
            self.assertIn("NOT VERIFIED", d["not_comparable"][0]["reason"])
        doc = e_doc("e1", ["x"])
        del doc["host"]
        d = ED.extract({"e1": report(self.tmp, "nohost.json", doc)})
        self.assertEqual(d["digests"], {})
        self.assertIsNone(d["host"])

    def test_a_missing_or_unstated_split_is_not_verified(self):
        doc = e_doc("e1", ["x"])
        del doc["results"][0]["baseline_split"]
        d = ED.extract({"e1": report(self.tmp, "nosplit.json", doc)})          # no split anywhere in the report
        self.assertEqual(d["digests"], {})
        self.assertIn("NOT VERIFIED", d["not_comparable"][0]["reason"])
        doc["provenance"] = {"baseline_split": "blocks"}                       # the report's provenance states it: accepted
        d = ED.extract({"e1": report(self.tmp, "provsplit.json", doc)})
        self.assertEqual(list(d["digests"]), ["x"])
        self.assertEqual(d["provenance"]["x"]["baseline_split"], "blocks")

    def test_the_e3_split_is_read_from_the_report_not_assumed(self):
        d = ED.extract({"e3": report(self.tmp, "e3ok.json", e3_doc())})
        self.assertEqual(len(d["digests"]), 4)
        self.assertTrue(all(p["baseline_split"] == "blocks" for p in d["provenance"].values()))
        d = ED.extract({"e3": report(self.tmp, "e3h.json", e3_doc(split="halves"))})
        self.assertEqual(d["digests"], {})
        self.assertEqual(len(d["not_comparable"]), 4)
        self.assertIn("halves", d["not_comparable"][0]["reason"])
        d = ED.extract({"e3": report(self.tmp, "e3n.json", e3_doc(split=None))})   # report does not state its split
        self.assertEqual(d["digests"], {})
        self.assertEqual(len(d["not_comparable"]), 4)

    def test_an_invalid_recorded_digest_is_not_verified(self):
        doc = e_doc("e1", ["x"])
        doc["results"][0]["score_digest"] = "12345"
        d = ED.extract({"e1": report(self.tmp, "baddigest.json", doc)})
        self.assertEqual(d["digests"], {})
        self.assertIn("16 hex", d["not_comparable"][0]["reason"])

    def test_wrong_experiment_mixed_host_or_conflicting_digest_is_refused(self):
        p1 = report(self.tmp, "a.json", e_doc("e1", ["x"]))
        with self.assertRaises(ValueError):
            ED.extract({"e2": p1})
        p2 = report(self.tmp, "b.json", e_doc("e2", ["y"], host="other"))
        with self.assertRaises(ValueError):
            ED.extract({"e1": p1, "e2": p2})
        p3 = report(self.tmp, "c.json", e_doc("e1", ["x"]))
        p4 = report(self.tmp, "d.json", dict(e_doc("e0b", ["x"]), results=[{"candidate": {"name": "x"}, "score_digest": "f" * 16, "baseline_split": "blocks"}]))
        with self.assertRaises(ValueError):
            ED.extract({"e1": p3, "e0b": p4})          # the same scorer name with two different recorded digests

    def test_inputs_are_not_modified_and_output_is_never_overwritten(self):
        p1 = report(self.tmp, "e1.json", e_doc("e1", ["e1_mahalanobis_v5"]))
        before = RC.file_sha256(p1)
        out = os.path.join(self.tmp, "exp.json")
        with mock.patch("builtins.print"):
            self.assertEqual(ED.main(["--out", out, "--e1", p1]), 0)
            self.assertEqual(ED.main(["--out", out, "--e1", p1]), 2)
        self.assertEqual(RC.file_sha256(p1), before)
        self.assertEqual(json.load(open(out))["digests"], {"e1_mahalanobis_v5": "%016x" % 1})

    def test_unreadable_or_malformed_input_exit_6(self):
        out = os.path.join(self.tmp, "x.json")
        with mock.patch("builtins.print"), mock.patch("sys.stderr"):
            self.assertEqual(ED.main(["--out", out, "--e1", os.path.join(self.tmp, "missing.json")]), 6)
            bad = report(self.tmp, "bad.json", {"experiment": "e1", "host": HOST, "platform": "linux", "results": [{"nope": 1}]})
            self.assertEqual(ED.main(["--out", out, "--e1", bad]), 6)
        self.assertFalse(os.path.exists(out))

    def test_reader_matches_the_structure_the_recorded_runs_write(self):
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        cand = open(os.path.join(here, "candidates.py"), encoding="utf-8").read()
        snn = open(os.path.join(here, "snn_controls.py"), encoding="utf-8").read()
        self.assertIn('out = {"experiment": exp, "what": EXPERIMENTS[exp], "host": bh["host"], "platform": bh["platform"], "results": []', cand)
        self.assertIn('c["name"], r["score_digest"]', cand)
        self.assertIn('"digest": r["score_digest"]}', snn)
        self.assertIn('res = {"experiment": "e3"', snn)
        self.assertIn('res["baselines"][b] = {', snn)


class UseInRun(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        base, ev = X.make(seed=1, n_base=3000, ben_blocks=120, ben_len=50, attack_runs=40)
        self.b, self.e = os.path.join(self.tmp, "b.jsonl"), os.path.join(self.tmp, "e.jsonl")
        X.write_cache(self.b, "baseline", HOST, "linux", "e1", base)
        X.write_cache(self.e, "eval", HOST, "linux", "e2", ev)

    def build(self, expect):
        f = [(k, (lambda k=k: X.SynScorer(k, k))) for k in "AB"]
        with mock.patch("sys.stderr"):
            return R.build(self.b, self.e, HOST, None, expect=expect, factories=f, B=30)

    def doc(self, digests, **kw):
        d = X.expected_doc(digests, HOST, "linux")
        d.update(kw)
        return d

    def test_partial_expectation_reports_verified_and_not_verified_separately(self):
        r0 = self.build(None)
        self.assertEqual(r0["expect"]["not_verified"], ["A", "B"])
        r = self.build(self.doc({"A": r0["scorer_digests"]["A"]}))
        self.assertEqual(r["expect"]["checked"], ["A"])
        self.assertEqual(r["expect"]["not_verified"], ["B"])
        self.assertEqual(r["expect"]["mismatch"], [])
        self.assertEqual(r["expect"]["provenance"]["A"]["source_file"], "r.json")
        text = R.render(dict(r, input=R.evidence(self.b, self.e, HOST)))
        self.assertIn("VERIFIED against a recorded report: ['A']", text)
        self.assertIn("NOT VERIFIED (no recorded digest supplied): ['B']", text)

    def test_mismatch_is_reported(self):
        r = self.build(self.doc({"A": "0" * 16}))
        self.assertEqual(r["expect"]["mismatch"][0]["scorer"], "A")

    def test_expected_file_for_another_platform_or_host_is_refused(self):
        with self.assertRaises(R.Refused):
            self.build(self.doc({"A": "0" * 16}, platform="windows"))
        with self.assertRaises(R.Refused):
            self.build(self.doc({"A": "0" * 16}, host="other"))

    def test_a_self_consistent_document_for_another_host_or_platform_is_refused(self):
        r0 = self.build(None)
        for host, platform in (("other-host", "linux"), (HOST, "windows")):
            d = X.expected_doc({"A": r0["scorer_digests"]["A"]}, host, platform)      # provenance agrees with the document, but not with the caches
            with self.assertRaises(R.Refused) as cm:
                self.build(d)
            self.assertIn("caches", str(cm.exception))

    def test_a_bare_mapping_or_wrong_schema_is_refused(self):
        r0 = self.build(None)
        for bad in (dict(r0["scorer_digests"]), self.doc({"A": "0" * 16}, schema="other"), [], "x"):
            with self.assertRaises(R.Refused):
                self.build(bad)

    def test_missing_or_invalid_host_or_platform_is_refused(self):
        for k in ("host", "platform"):
            for v in (None, "", 5):
                with self.assertRaises(R.Refused):
                    self.build(self.doc({"A": "0" * 16}, **{k: v}))
            d = self.doc({"A": "0" * 16})
            del d[k]
            with self.assertRaises(R.Refused):
                self.build(d)

    def test_malformed_digests_or_provenance_are_refused(self):
        base = lambda: self.doc({"A": "0" * 16})                              # noqa: E731
        cases = []
        d = base(); d["digests"]["A"] = "xyz"; cases.append(d)                 # not 16 hex
        d = base(); d["digests"]["A"] = "0" * 15; cases.append(d)
        d = base(); d["digests"]["A"] = "G" * 16; cases.append(d)
        d = base(); d["provenance"] = {}; cases.append(d)                      # digest without provenance
        d = base(); d["provenance"]["Z"] = dict(d["provenance"]["A"]); cases.append(d)   # provenance without digest
        d = base(); d["provenance"]["A"]["baseline_split"] = "halves"; cases.append(d)
        d = base(); del d["provenance"]["A"]["baseline_split"]; cases.append(d)
        d = base(); d["provenance"]["A"]["host"] = "other"; cases.append(d)
        d = base(); d["provenance"]["A"]["platform"] = "windows"; cases.append(d)
        d = base(); d["provenance"]["A"]["experiment"] = "e9"; cases.append(d)
        d = base(); d["provenance"]["A"]["source_sha256"] = "abc"; cases.append(d)
        d = base(); del d["provenance"]["A"]["source_file"]; cases.append(d)
        d = base(); del d["provenance"]["A"]["json_path"]; cases.append(d)
        d = base(); d["provenance"]["A"] = "text"; cases.append(d)
        d = base(); del d["not_comparable"]; cases.append(d)
        d = base(); d["digests"] = []; cases.append(d)
        for i, c in enumerate(cases):
            with self.subTest(i=i), self.assertRaises(R.Refused):
                self.build(c)

    def test_a_malformed_document_is_refused_before_any_scorer_runs(self):
        called = []
        f = [("A", lambda: called.append(1) or X.SynScorer("A", "A"))]
        with mock.patch("sys.stderr"), self.assertRaises(R.Refused):
            R.build(self.b, self.e, HOST, None, expect=self.doc({"A": "nope"}), factories=f, B=30)
        self.assertEqual(called, [])

    def test_cli_refuses_a_non_json_or_malformed_expect_file_with_exit_6(self):
        bad = os.path.join(self.tmp, "bad.json")
        open(bad, "w").write("not json")
        mal = os.path.join(self.tmp, "mal.json")
        json.dump({"A": "0" * 16}, open(mal, "w"))
        for i, ex in enumerate((bad, mal, os.path.join(self.tmp, "none.json"))):
            args = ["--host", HOST, "--base-cache", self.b, "--eval-cache", self.e, "--out", os.path.join(self.tmp, "o%d" % i), "--expect", ex]
            with mock.patch.object(R.SC, "default_factories", lambda m: [(k, (lambda k=k: X.SynScorer(k, k))) for k in "AB"]), \
                    mock.patch.object(R.SC, "default_seed_families", lambda: []), mock.patch.object(R.V, "RESAMPLES", 30), mock.patch("builtins.print"), mock.patch("sys.stderr"):
                self.assertEqual(R.main(args), 6, ex)
            self.assertFalse(os.path.exists(os.path.join(self.tmp, "o%d.json" % i)))


if __name__ == "__main__":
    unittest.main()
