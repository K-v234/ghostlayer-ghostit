import ast
import json
import os
import tempfile
import unittest

from model_pipeline.gie import evolution as E

SIG = {
    "misses": [{"scenario": "shadow_copy_delete", "family": "ransomware", "platform": "windows", "recall": 0.0, "runs": 3}, {"scenario": "beacon_slow", "recall": 1.0}],
    "false_alarms": [{"scorer": "host", "per_day": 688, "budget": 25}, {"scorer": "novelty", "per_day": 10, "budget": 25}],
    "telemetry_gaps": [{"machine": "win-test-01", "kind": "sensor_silence", "detail": "no telemetry for 600 s"}],
    "drift": [{"machine": "vm-test", "feature": "writes", "shift_spreads": 4.2}],
    "deception": {"never_exercised": ["decoy-mysql"], "coverage_fraction": 0.5},
    "source_audit": {"types": {"token_elevate": {"events": 0, "delivered": False, "feeds": "elevate"}, "thread_inject": {"events": 9, "delivered": True, "feeds": "inject"}, "file_open": {"events": 0, "delivered": False, "feeds": None}}},
}


class Proposals(unittest.TestCase):
    def test_every_proposal_has_all_nine_fields_names_its_evidence_and_is_a_draft(self):
        ps = E.from_signals(SIG)
        self.assertEqual(len(ps), 6)          # 1 miss, 1 FA, 1 gap, 1 drift, 1 decoy, 1 undelivered type (the 1.0 recall, in-budget scorer, delivered and no-feed types give none)
        for p in ps:
            p.validate()
            self.assertEqual((p.status, p.needs_human_decision), ("draft", True))
            self.assertTrue(p.proposal_id.startswith("EV-"))
            self.assertTrue(all(e["source"] and e["item"] for e in p.evidence))
            for f in E.FIELDS:
                self.assertTrue(getattr(p, f))

    def test_count_matches_the_signals(self):
        ps = E.from_signals(SIG)
        cats = sorted(p.category for p in ps)
        self.assertEqual(cats.count("sensor reliability improvement"), 2)
        self.assertEqual(sum("shadow_copy_delete" in p.problem for p in ps), 1)

    def test_no_invented_numbers_in_expected_benefit(self):
        for p in E.from_signals(SIG):
            self.assertNotRegex(p.benefit, r"\d")
            self.assertIn("Hypothesis", p.benefit)

    def test_deterministic_and_bounded(self):
        a, b = E.from_signals(SIG), E.from_signals(json.loads(json.dumps(SIG)))
        self.assertEqual([p.proposal_id for p in a], [p.proposal_id for p in b])
        self.assertEqual(E.render(a), E.render(b))
        many = {"misses": [{"scenario": "s%d" % i, "recall": 0.0} for i in range(100)]}
        self.assertEqual(len(E.from_signals(many)), E.MAX_PROPOSALS)

    def test_empty_signals_say_nothing_is_not_proof(self):
        self.assertEqual(E.from_signals({}), [])
        self.assertIn("not proof", E.render([]))

    def test_validation_refuses_missing_fields_evidence_and_non_drafts(self):
        p = E.from_signals(SIG)[0]
        for mut in ({"evidence": []}, {"evidence": [{"source": "", "item": "x"}]}, {"rollback": " "}, {"category": "x"}, {"status": "approved"}, {"needs_human_decision": False}):
            q = E.Proposal(**{**p.__dict__, **mut})
            with self.assertRaises(E.ProposalError):
                q.validate()

    def test_bad_numbers_in_signals_give_no_proposal_instead_of_a_crash(self):
        self.assertEqual(E.from_signals({"misses": [{"scenario": "a", "recall": None}], "false_alarms": [{"scorer": "x", "per_day": "many", "budget": 1}]}), [])

    def test_the_module_cannot_merge_sign_deploy_or_reach_the_network(self):
        tree = ast.parse(open(E.__file__, encoding="utf-8").read())
        mods = set()
        for n in ast.walk(tree):
            if isinstance(n, ast.Import):
                mods |= {a.name.split(".")[0] for a in n.names}
            elif isinstance(n, ast.ImportFrom):
                mods.add((n.module or "").split(".")[0])
        self.assertEqual(mods, {"argparse", "hashlib", "json", "dataclasses"})       # no subprocess, socket, os, shutil, http, urllib

    def test_cli_writes_markdown(self):
        d = tempfile.mkdtemp()
        sp, op = os.path.join(d, "s.json"), os.path.join(d, "o.md")
        json.dump(SIG, open(sp, "w"))
        self.assertEqual(E.main(["--signals", sp, "--out", op]), 0)
        t = open(op).read()
        self.assertIn("DRAFT", t)
        self.assertIn("9. Rollback:", t)


if __name__ == "__main__":
    unittest.main()
