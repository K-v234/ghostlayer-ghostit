import json
import os
import shutil
import tempfile
import unittest

import numpy as np

from model_pipeline.gie import failure_analysis as FA
from model_pipeline.gie import family_eval as F
from model_pipeline.gie import research_cache as RC
from model_pipeline.gie.test_gie_research_eval import Base as _Base

NV1, NV5 = 17, len(F.NAMES)
V5 = {n: j for j, n in enumerate(F.NAMES)}
V1 = None


def v1i(name):
    global V1
    V1 = V1 or list(RC._v1_module().BEHAVIORAL_FEATURES)
    return V1.index(name)


def win(ws, label, run, scen, beh, rng, bump=None, v1bump=None, beacon=()):
    x = [float(rng.gamma(2.0, 1.0)) for _ in range(NV5)]
    for k, v in (bump or {}).items():
        x[V5[k]] = v
    v1 = [float(rng.gamma(2.0, 1.0)) for _ in range(NV1)]
    for k, v in (v1bump or {}).items():
        v1[v1i(k)] = v
    return {"ws": ws, "i": 0, "n": 5, "run_id": run, "scenario_id": scen, "label": label, "family": "x", "kind": "run" if label == "malicious" else "baseline",
            "split": "dev", "interpreter": "native", "behaviour": beh, "p_start": ws - (ws % 600), "p_end": ws + 600, "v1": {"a:0": v1}, "v5_host": {"x": x, "m": [True] * NV5},
            "v5_fams": {}, "pairs": [], "dests": [], "flows": [], "beacon": [list(b) for b in beacon], "priv": 0, "tree_fams": []}


def baseline(n=240, seed=1):
    rng = np.random.default_rng(seed)
    return [win(1000.0 + 15 * i, "benign", "base", "baseline_clean", "baseline_clean", rng) for i in range(n)]


def evalset(seed, att_sid, att_beh, att_bump, att_v1bump, look_bump=None, runs=8):
    """benign office windows (like the baseline), optionally a benign look-alike workload, and attack runs."""
    rng = np.random.default_rng(seed)
    out, t = [], 50000.0
    for r in range(runs):
        for _ in range(8):
            out.append(win(t, "benign", "bo%d" % r, "benign_office_idle", "office_idle", rng))
            t += 15
        t += 600
    if look_bump is not None:
        for r in range(runs):
            for _ in range(8):
                out.append(win(t, "benign", "bl%d" % r, "benign_backup_job", "backup_job", rng, bump=look_bump))
                t += 15
            t += 600
    for r in range(runs):
        for _ in range(8):
            out.append(win(t, "malicious", "at%d" % r, att_sid, att_beh, rng, bump=att_bump, v1bump=att_v1bump))
            t += 15
        t += 600
    return out


class Stats(unittest.TestCase):
    def test_auroc_matches_sklearn_including_ties(self):
        from sklearn.metrics import roc_auc_score
        rng = np.random.default_rng(0)
        x = np.round(rng.normal(size=300), 1)
        y = (rng.random(300) < 0.4).astype(int)
        self.assertAlmostEqual(FA.auroc(x, y), roc_auc_score(y, x), places=12)
        x[:20] = np.nan
        self.assertAlmostEqual(FA.auroc(x, y), roc_auc_score(y[20:], x[20:]), places=12)
        self.assertIsNone(FA.auroc([1.0, 2.0], [1, 1]))

    def test_ceiling_is_leave_one_group_out_and_noise_gives_no_ceiling(self):
        rng = np.random.default_rng(1)
        Z = rng.normal(size=(80, 21))
        y = np.array([0, 1] * 40)
        groups = list(range(80))                       # every window its own group
        a, _ = FA.lda_ceiling(Z, y, groups)
        self.assertLess(a, 0.70)                       # in-sample LDA on 80 rows x 21 features would be ~0.95
        # a real signal is found
        Z2 = Z.copy()
        Z2[:, 3] += 3 * y
        a2, _ = FA.lda_ceiling(Z2, y, groups)
        self.assertGreater(a2, 0.9)

    def test_best_feature_is_chosen_on_one_half_and_judged_on_the_other(self):
        rng = np.random.default_rng(2)
        n = 400
        groups = ["g%d" % (i // 5) for i in range(n)]
        y = np.array([int((i // 5) // 2 % 2) for i in range(n)])    # classes come in pairs of runs, so each half holds both
        cols = {"noise%d" % j: rng.normal(size=n) for j in range(60)}
        split = {g: (int(g[1:]) % 2) for g in groups}
        b = FA.best_feature(cols, y, groups, split)
        self.assertGreater(b["select_auroc"], b["heldout_auroc"])                  # selection bias is visible, the held-out figure is the honest one
        self.assertLess(b["heldout_auroc"], 0.62)
        # a feature that separates the SELECT half perfectly and the opposite way round on the TEST half must not pass
        flip = np.array([(y[i] if split[groups[i]] == 0 else 1 - y[i]) for i in range(n)], dtype=float) + rng.normal(size=n) * 0.05
        b = FA.best_feature({"flip": flip}, y, groups, split)
        self.assertEqual(b["feature"], "flip")
        self.assertGreater(b["select_auroc"], 0.95)
        self.assertLess(b["heldout_auroc"], 0.1)
        flip2 = 1.0 - flip + rng.normal(size=n) * 0.05
        b = FA.best_feature({"flip2": flip2}, y, groups, split)
        self.assertEqual(b["direction"], "attack lower")
        self.assertLess(b["heldout_auroc"], 0.1)
        cols["real"] = y + rng.normal(size=n) * 0.3
        b = FA.best_feature(cols, y, groups, split)
        self.assertEqual(b["feature"], "real")
        self.assertGreater(b["heldout_auroc"], 0.9)


class Attribution(unittest.TestCase):
    def run_one(self, att_sid, att_beh, att_bump, att_v1bump, look_bump=None):
        base = baseline()
        ev = evalset(7, att_sid, att_beh, att_bump, att_v1bump, look_bump)
        return FA.analyse(base, ev, "blocks", boot=0)["behaviours"][att_beh]

    def test_dark_signature_is_telemetry(self):
        # the signature feature is zero everywhere, as shadow_delete_ct is on Windows
        r = self.run_one("sim_shadow_copy_delete", "shadow_copy_delete", {"shadow_delete_ct": 0.0}, {"shadow_delete_ct": 0.0})
        self.assertEqual(r["verdict"]["primary"], "TELEMETRY")
        self.assertTrue(all(s["attack_nonzero"] < 0.1 for s in r["signature"].values()))

    def test_present_but_inseparable_is_representation(self):
        r = self.run_one("sim_bulk_file_modify", "bulk_file_modify", {}, {})
        self.assertEqual(r["verdict"]["primary"], "REPRESENTATION")
        self.assertLess(r["best_feature"]["heldout_auroc"], 0.70)

    def test_benign_lookalike_the_baseline_never_saw_is_baseline_coverage(self):
        big = {"file_write_rate": 400.0, "write_ext_diversity": 40.0, "file_rename_rate": 80.0, "rename_ext_unique_ct": 30.0}
        r = self.run_one("sim_bulk_file_modify", "bulk_file_modify", big, {}, look_bump=big)
        self.assertEqual(r["verdict"]["primary"], "BASELINE")
        self.assertGreaterEqual(r["lookalike_windows_beyond_envelope"]["mahalanobis"], 0.25)
        self.assertEqual(r["lookalike_scenarios"], ["benign_backup_job"])

    def test_signature_is_separable_when_no_lookalike_exists(self):
        big = {"file_write_rate": 400.0, "write_ext_diversity": 40.0, "file_rename_rate": 80.0, "rename_ext_unique_ct": 30.0}
        r = self.run_one("sim_bulk_file_modify", "bulk_file_modify", big, {})
        self.assertNotIn(r["verdict"]["primary"], ("TELEMETRY", "REPRESENTATION"))
        self.assertGreater(r["best_feature"]["heldout_auroc"], 0.9)

    def test_rules_apply_in_the_fixed_order_and_model_rule_needs_a_gap(self):
        sig = {"v1:x": {"attack_nonzero": 0.9}}
        base = {"signature": sig, "best_feature": {"heldout_auroc": 0.6, "feature": "v5:y"}, "best_feature_vs_lookalikes": None, "supervised_ceiling_auroc": 0.9,
                "ewma_mahalanobis_auroc": 0.6, "lookalike_windows_beyond_envelope": {"mahalanobis": 0.0}}
        v = FA.attribute(base)
        self.assertEqual(v["primary"], "MODEL")                                             # ceiling 0.90 vs 0.60
        v = FA.attribute(dict(base, ewma_mahalanobis_auroc=0.80))
        self.assertEqual(v["primary"], "UNRESOLVED")                                        # gap 0.10 < 0.15
        v = FA.attribute(dict(base, supervised_ceiling_auroc=0.6))
        self.assertEqual(v["primary"], "REPRESENTATION")
        v = FA.attribute(dict(base, signature={"v1:x": {"attack_nonzero": 0.0}}))
        self.assertEqual(v["primary"], "TELEMETRY")
        v = FA.attribute(dict(base, lookalike_windows_beyond_envelope={"mahalanobis": 0.4}))
        self.assertEqual(v["primary"], "BASELINE")
        self.assertIn("MODEL", v["also"])

    def test_labels_never_change_a_score(self):
        base = baseline()
        ev = evalset(7, "sim_bulk_file_modify", "bulk_file_modify", {}, {})
        a = FA.analyse(base, ev, "blocks", boot=0)
        flipped = [dict(w, label=w["label"]) for w in ev]
        b = FA.analyse(base, flipped, "blocks", boot=0)
        self.assertEqual(a["envelope"], b["envelope"])
        self.assertEqual(a["benign_workloads"], b["benign_workloads"])


class Timers(unittest.TestCase):
    def test_new_timer_candidates_are_counted_against_the_baseline(self):
        rng = np.random.default_rng(0)
        base = [win(1000.0 + 15 * i, "benign", "b", "baseline_clean", "x", rng, beacon=[("updater", "1.1.1.1:443", 20, 0.05)]) for i in range(10)]
        att = [win(5000.0 + 15 * i, "malicious", "a", "sim_beacon", "beacon", rng, beacon=[("evil", "9.9.9.9:443", 12, 0.1)]) for i in range(4)]
        ben = [win(9000.0 + 15 * i, "benign", "c", "benign_browse", "browse", rng, beacon=[("updater", "1.1.1.1:443", 20, 0.05)]) for i in range(4)]
        t = FA.beacon_table(att, ben, base)
        self.assertEqual(t["attack"]["with_new_timer_candidate"], 1.0)
        self.assertEqual(t["benign"]["with_new_timer_candidate"], 0.0)
        self.assertEqual(t["benign"]["with_timer_candidate"], 1.0)
        # a baseline pair that was NOT regular does not make the same pair 'known' when it later becomes a timer
        base2 = [win(1000.0 + 15 * i, "benign", "b", "baseline_clean", "x", rng, beacon=[("evil", "9.9.9.9:443", 12, 0.9)]) for i in range(5)]
        self.assertEqual(FA.beacon_table(att, ben, base2)["attack"]["with_new_timer_candidate"], 1.0)
        # a jittery pair (cv above the limit) is not a candidate
        t = FA.beacon_table([win(1.0, "malicious", "a", "x", "beacon", rng, beacon=[("evil", "d", 12, 0.9)])], [], base)
        self.assertEqual(t["attack"]["with_timer_candidate"], 0.0)


class Cli(_Base):
    def test_end_to_end_on_built_caches_never_overwrites_and_never_touches_sources(self):
        self.build_both()
        before = {p: RC.file_sha256(p) for p in (self.bc, self.ec)}
        out = os.path.join(self.d, "fa.json")
        self.assertEqual(FA.main(["--base-cache", self.bc, "--eval-cache", self.ec, "--boot", "0", "--json", out]), 0)
        rep = json.load(open(out))
        self.assertIn("lolbin_chain", rep["behaviours"])
        self.assertIn(rep["behaviours"]["lolbin_chain"]["verdict"]["primary"], ("TELEMETRY", "REPRESENTATION", "BASELINE", "MODEL", "UNRESOLVED"))
        self.assertEqual(FA.main(["--base-cache", self.bc, "--eval-cache", self.ec, "--boot", "0", "--json", out]), 2)      # report exists: not overwritten
        self.assertEqual({p: RC.file_sha256(p) for p in before}, before)

    def test_a_missing_cache_is_an_error(self):
        with self.assertRaises((OSError, RC.CacheError)):
            FA.main(["--base-cache", os.path.join(self.d, "no"), "--eval-cache", os.path.join(self.d, "no2")])


if __name__ == "__main__":
    unittest.main()
