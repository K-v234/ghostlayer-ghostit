"""Federated learning core: model, Merkle-signed reference, DP, FLTrust against Byzantine clients.  Run (repo root):
  python -m unittest fl.test_core -v"""
import math
import os
import sys
import unittest

import numpy as np

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from fl import aggregate, dp, merkle, model, synth   # noqa: E402


class Model(unittest.TestCase):
    def test_gradient_matches_numerical_gradient(self):
        sp = model.Spec(6, 3)
        p = sp.init(1)
        X = np.random.default_rng(2).normal(size=(8, 6))
        g = model.grad(sp, p, X)
        num = np.zeros_like(p)
        for i in range(0, len(p), 7):
            e = np.zeros_like(p); e[i] = 1e-6
            num[i] = (model.loss(sp, p + e, X) - model.loss(sp, p - e, X)) / 2e-6
        idx = list(range(0, len(p), 7))
        self.assertTrue(np.allclose(g[idx], num[idx], atol=1e-6))

    def test_training_separates_benign_from_malicious(self):
        r = np.random.default_rng(0); A = synth.world()
        X = synth.benign(A, 800, r)
        sp = model.Spec(16, 4); p0 = sp.init(0)
        p = model.train(sp, p0, X, epochs=40, lr=0.1)
        Xb, Xm = synth.benign(A, 300, r), synth.malicious(A, 300, r)
        self.assertLess(model.loss(sp, p, X), model.loss(sp, p0, X) * 0.5)
        self.assertGreater(model.auroc(model.scores(sp, p, Xb), model.scores(sp, p, Xm)), 0.95)

    def test_auroc_basics(self):
        self.assertEqual(model.auroc([1, 2, 3], [4, 5, 6]), 1.0)
        self.assertEqual(model.auroc([4, 5, 6], [1, 2, 3]), 0.0)
        self.assertEqual(model.auroc([1, 1], [1, 1]), 0.5)


class Reference(unittest.TestCase):
    def setUp(self):
        r = np.random.default_rng(3); A = synth.world()
        X = np.vstack([synth.benign(A, 40, r), synth.malicious(A, 10, r)])
        self.ds = merkle.ReferenceDataset(X, [0] * 40 + [1] * 10, ["redteam"] * 20 + ["synthetic"] * 20 + ["darpa_tc"] * 10, "2026Q4")
        self.priv, self.pub = merkle.generate_keypair()
        self.sig = self.ds.sign(self.priv)

    def test_genuine_dataset_verifies(self):
        self.assertTrue(merkle.verify(self.ds, self.sig, self.pub))

    def test_any_change_is_detected(self):
        for mutate in (lambda d: d.X.__setitem__((3, 2), d.X[3, 2] + 0.01),
                       lambda d: d.labels.__setitem__(41, 0),
                       lambda d: d.sources.__setitem__(0, "synthetic"),
                       lambda d: setattr(d, "version", "2027Q1"),
                       lambda d: (d.X.__setitem__(slice(0, 2), d.X[[1, 0]]))):
            r = np.random.default_rng(3); A = synth.world()
            X = np.vstack([synth.benign(A, 40, r), synth.malicious(A, 10, r)])
            ds = merkle.ReferenceDataset(X, [0] * 40 + [1] * 10, ["redteam"] * 20 + ["synthetic"] * 20 + ["darpa_tc"] * 10, "2026Q4")
            mutate(ds)
            with self.assertRaises(merkle.DatasetError):
                merkle.verify(ds, self.sig, self.pub)

    def test_wrong_key_and_garbage_signature_fail(self):
        _, other = merkle.generate_keypair()
        for sig, pub in ((self.sig, other), ("zz", self.pub), ("00" * 64, self.pub)):
            with self.assertRaises(merkle.DatasetError):
                merkle.verify(self.ds, sig, pub)

    def test_a_leaf_cannot_masquerade_as_an_inner_node(self):
        a, b = b"x" * 10, b"y" * 10
        import hashlib
        fake_leaf = hashlib.sha256(b"\x00" + a).digest() + hashlib.sha256(b"\x00" + b).digest()
        self.assertNotEqual(merkle.root([a, b]), merkle.root([fake_leaf]))

    def test_normalisation_stats_come_from_the_benign_reference_only(self):
        mean, std = self.ds.stats()
        self.assertTrue(np.allclose(mean, self.ds.benign().mean(0), atol=1e-5))


class Privacy(unittest.TestCase):
    def test_sigma_follows_the_gaussian_mechanism(self):
        self.assertAlmostEqual(dp.sigma(1.0, 0.1, 1e-5), math.sqrt(2 * math.log(1.25e5)) / 0.1)
        self.assertAlmostEqual(dp.sigma(2.0, 1.0, 1e-5), 2 * math.sqrt(2 * math.log(1.25e5)))

    def test_clipping_bounds_the_update_and_noise_has_the_stated_scale(self):
        r = np.random.default_rng(0)
        big = np.ones(50000) * 5
        out = dp.privatize(big, 1.0, 1.0, 1e-5, r)
        s = dp.sigma(1.0, 1.0, 1e-5)
        noise = out - dp.clip(big, 1.0)
        self.assertAlmostEqual(float(noise.std()), s, delta=s * 0.03)
        self.assertLessEqual(np.linalg.norm(dp.clip(big, 1.0)), 1.0 + 1e-9)
        self.assertTrue(np.array_equal(dp.privatize(big, 1.0, math.inf, 1e-5, r), dp.clip(big, 1.0)))

    def test_budget_is_enforced(self):
        b = dp.Budget(0.25)
        b.charge(0.1, 1e-5); b.charge(0.1, 1e-5)
        with self.assertRaises(dp.BudgetExhausted):
            b.charge(0.1, 1e-5)

    def test_bad_parameters_are_refused(self):
        for args in ((1, 0, 1e-5), (1, 1, 0), (1, 1, 1), (0, 1, 1e-5)):
            with self.assertRaises(ValueError):
                dp.sigma(*args)


class Robust(unittest.TestCase):
    def setUp(self):
        r = np.random.default_rng(5)
        self.ref = r.normal(size=30); self.ref /= np.linalg.norm(self.ref)
        self.honest = [self.ref + r.normal(0, 0.15, 30) for _ in range(7)]

    def test_honest_clients_are_aggregated_close_to_the_reference(self):
        agg, s = aggregate.fltrust(self.honest, self.ref)
        self.assertTrue(all(x > 0.5 for x in s))
        self.assertGreater(aggregate.cosine(agg, self.ref), 0.92)

    def test_sign_flip_and_noise_attackers_get_no_weight(self):
        bad = [-5 * self.ref, np.random.default_rng(9).normal(size=30) * 50, np.zeros(30), np.full(30, np.nan)]
        agg, s = aggregate.fltrust(self.honest + bad, self.ref)
        self.assertEqual(s[7], 0.0); self.assertEqual(s[9], 0.0); self.assertEqual(s[10], 0.0)
        self.assertGreater(aggregate.cosine(agg, self.ref), 0.92)
        self.assertLessEqual(np.linalg.norm(agg), np.linalg.norm(self.ref) * 1.001)

    def test_a_scaled_up_aligned_attacker_cannot_dominate(self):
        huge = self.ref * 1e6
        agg, _ = aggregate.fltrust(self.honest + [huge], self.ref)
        self.assertLessEqual(np.linalg.norm(agg), np.linalg.norm(self.ref) * 1.001)

    def test_majority_of_attackers_still_cannot_move_the_model_the_wrong_way(self):
        bad = [-self.ref * 3 for _ in range(20)]
        agg, _ = aggregate.fltrust(self.honest[:3] + bad, self.ref)
        self.assertGreater(aggregate.cosine(agg, self.ref), 0.9)
        plain = aggregate.fedavg(self.honest[:3] + bad)
        self.assertLess(aggregate.cosine(plain, self.ref), 0)          # the baseline is destroyed by the same attack

    def test_all_attackers_means_refuse(self):
        with self.assertRaises(aggregate.AllClientsRejected):
            aggregate.fltrust([-self.ref, -2 * self.ref], self.ref)
        with self.assertRaises(aggregate.AllClientsRejected):
            aggregate.fltrust(self.honest, np.zeros(30))


class CentralDP(unittest.TestCase):
    def test_one_clients_influence_is_bounded_whatever_it_sends(self):
        r = np.random.default_rng(0)
        ref = r.normal(size=40); ref /= np.linalg.norm(ref)
        ups = [ref + r.normal(0, 0.3, 40) for _ in range(12)]
        base, _, sens = aggregate.fltrust_bounded(ups, ref, rho=0.5)
        for adversary in (ref * 1e9, -ref, ref * 0.001, r.normal(size=40) * 1e6, np.zeros(40), ref + 1e-9):
            changed = ups[:5] + [adversary] + ups[6:]
            agg, _, s2 = aggregate.fltrust_bounded(changed, ref, rho=0.5)
            self.assertEqual(s2, sens)
            self.assertLessEqual(np.linalg.norm(agg - base), sens * (1 + 1e-9) + 1e-12)
        self.assertAlmostEqual(sens, 1.0 / (0.5 * 12))

    def test_cohort_planning(self):
        d, delta = 280, 1e-5
        e1000 = dp.plan_central(1000, d, delta)
        self.assertAlmostEqual(e1000, math.sqrt(2 * math.log(1.25 / delta)) * math.sqrt(d) / (0.5 * 1000 * 0.5))
        self.assertLess(e1000, 0.4)
        self.assertEqual(dp.plan_central(20, d, delta), None)                  # too small: federation must not run
        self.assertEqual(dp.plan_central(1, d, delta), None)
        self.assertEqual(dp.plan_central(10 ** 6, d, delta), 0.1)             # never below the floor
        self.assertEqual(dp.plan_central(0, d, delta), None)
        n = dp.min_cohort(d, delta, 8.0)
        self.assertIsNotNone(dp.plan_central(n, d, delta)); self.assertIsNone(dp.plan_central(n - 1, d, delta))

    def test_attackers_are_still_down_weighted_in_the_bounded_aggregate(self):
        r = np.random.default_rng(1)
        ref = r.normal(size=40); ref /= np.linalg.norm(ref)
        honest = [ref + r.normal(0, 0.2, 40) for _ in range(6)]
        agg, s, _ = aggregate.fltrust_bounded(honest + [-ref] * 6, ref, rho=0.5)
        self.assertEqual(s[6:], [0.0] * 6)
        self.assertGreater(aggregate.cosine(agg, ref), 0.8)
        with self.assertRaises(aggregate.AllClientsRejected):
            aggregate.fltrust_bounded([-ref, -2 * ref], ref)


if __name__ == "__main__":
    unittest.main()
