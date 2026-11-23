"""In-memory federation simulation (same model, DP, FLTrust and FedAvg code as the real server, no database).
Used to measure what attackers and privacy noise do to detection quality.  python -m fl.sim"""
import math

import numpy as np

from . import aggregate, dp, model, synth


def run(n_clients=20, byz_frac=0.0, attack="sign_flip", epsilon=math.inf, rounds=12, aggregator="fltrust", seed=0,
        d=16, h=4, local_n=300, clip=1.0, delta=1e-5, epochs=3, lr=0.1, ref_shift=0.0, dp_mode="local", rho=0.5):
    r = np.random.default_rng(seed)
    A = synth.world(d, 3, seed)
    sp = model.Spec(d, h)
    p = sp.init(seed)
    # trusted reference: benign data from Ghost Layer's own traces. ref_shift > 0 makes it differ from what customers
    # really do (a different manifold), which is the realistic case and the reason to federate at all
    A_ref = A + ref_shift * np.random.default_rng(seed + 99).normal(size=A.shape)
    ref = synth.benign(A_ref, 200, r)
    mean, std = ref.mean(0), np.maximum(ref.std(0), 1e-6)
    nrm = lambda X: (X - mean) / std
    Xref = nrm(ref)
    clients = [nrm(synth.benign(A, local_n, r)) for _ in range(n_clients)]
    n_bad = int(round(byz_frac * n_clients))
    test_b, test_m = nrm(synth.benign(A, 400, r)), nrm(synth.malicious(A, 400, r))
    curve = [model.auroc(model.scores(sp, p, test_b), model.scores(sp, p, test_m))]
    for rd in range(rounds):
        ups = []
        for i, X in enumerate(clients):
            new = model.train(sp, p, X, epochs=epochs, lr=lr, seed=int(r.integers(1 << 30)))
            u = new - p
            if i < n_bad:
                if attack == "sign_flip":
                    u = -u
                elif attack == "noise":
                    u = r.normal(size=u.shape)
                elif attack == "scale":
                    u = u * 100
            ups.append(dp.privatize(u, clip, epsilon, delta, r) if dp_mode == "local" else dp.clip(u, clip))
        if aggregator == "reference_only":                       # no client contributes: the server just trains on its own reference
            agg = model.train(sp, p, Xref, epochs=epochs, lr=lr, seed=rd) - p
        elif aggregator == "fltrust_central":                   # bounded-weight FLTrust, noise added once to the aggregate
            ref_delta = model.train(sp, p, Xref, epochs=epochs, lr=lr, seed=rd) - p
            try:
                agg, _, sens = aggregate.fltrust_bounded(ups, ref_delta, rho)
            except aggregate.AllClientsRejected:
                curve.append(curve[-1]); continue
            if not math.isinf(epsilon):
                agg = agg + r.normal(0.0, dp.sigma(sens, epsilon, delta), size=agg.shape)
        elif aggregator == "fltrust":
            ref_delta = model.train(sp, p, Xref, epochs=epochs, lr=lr, seed=rd) - p
            try:
                agg, _ = aggregate.fltrust(ups, ref_delta)
            except aggregate.AllClientsRejected:
                curve.append(curve[-1]); continue
        else:
            agg = aggregate.fedavg(ups)
        p = p + agg
        curve.append(model.auroc(model.scores(sp, p, test_b), model.scores(sp, p, test_m)))
    return curve


if __name__ == "__main__":
    import sys
    print("Detection quality (AUROC; 0.5 = guessing). The reference data differs from what customers really do")
    print("(ref_shift=0.6): the realistic case, and the reason to federate. 20 clients, 8 rounds, mean of 4 seeds.")
    rows = [("reference only (no clients)", {"aggregator": "reference_only"}),
            ("FLTrust, no privacy noise", {}),
            ("FLTrust, 30% sign-flip attackers", {"byz_frac": .3}),
            ("FedAvg,  30% sign-flip attackers", {"byz_frac": .3, "aggregator": "fedavg"}),
            ("FLTrust, 60% sign-flip attackers", {"byz_frac": .6}),
            ("FedAvg,  60% sign-flip attackers", {"byz_frac": .6, "aggregator": "fedavg"}),
            ("FLTrust + local DP epsilon=100", {"epsilon": 100.0}),
            ("FLTrust + local DP epsilon=10", {"epsilon": 10.0}),
            ("FLTrust + local DP epsilon=1", {"epsilon": 1.0}),
            ("FLTrust + local DP epsilon=0.1 (spec)", {"epsilon": 0.1})]
    for lab, kw in rows:
        v = [run(n_clients=20, rounds=8, local_n=150, seed=s_, ref_shift=0.6, **kw)[-1] for s_ in range(4)]
        print("  %-38s %.3f" % (lab, sum(v) / 4))
        sys.stdout.flush()
