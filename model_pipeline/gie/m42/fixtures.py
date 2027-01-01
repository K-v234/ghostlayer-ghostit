"""SYNTHETIC fixtures. Everything here is invented for tests and is never evidence about any real scorer, machine or attack."""
from __future__ import annotations

import json

import numpy as np

from .. import research_cache as RC

SYNTHETIC = True


class SynScorer:
    """A fake scorer whose score is a number stored in each synthetic window (key in w['_syn']). No fit: like the stateless real scorers."""

    def __init__(self, name, key):
        self.name, self.key = name, key

    def describe(self):
        return {"name": self.name, "synthetic": True}

    def score_windows(self, windows):
        return [w["_syn"][self.key] for w in windows]

    def cost(self):
        return {}


class SeedScorer(SynScorer):
    """SYNTHETIC seeded scorer: the signal plus a small deterministic per-seed perturbation (so seeds differ but every seed carries the same information)."""

    def __init__(self, name, key, seed, noise=0.05):
        super().__init__(name, key)
        self.seed, self.noise = seed, noise

    def score_windows(self, windows):
        out = []
        for w in windows:
            r = np.random.default_rng([self.seed, int(w["ws"]) % 1000003]).normal()
            out.append(w["_syn"][self.key] + self.noise * r)
        return out


class FitScorer(SynScorer):
    fitted = None

    def fit(self, fit_windows, baseline_windows):
        self.fitted = (len(fit_windows), len(baseline_windows))


def _v1(sig, rng, names_n=17):
    v = [0.0] * names_n
    v[0] = float(sig)
    v[1] = float(3.0 * sig)        # exact multiple of column 0
    v[2] = float(rng.normal())     # independent noise
    v[3] = 0.0                      # constant
    v[4] = float(sig + 0.05 * rng.normal())  # near copy
    return v


def _win(ws, run_id, scenario, label, p_start, behaviour, syn, rng):
    return {"ws": float(ws), "i": 0, "n": 1, "run_id": run_id, "scenario_id": scenario, "label": label, "family": "syn", "kind": "run" if label == "malicious" else "benign",
            "split": "dev", "interpreter": "syn", "behaviour": behaviour, "p_start": float(p_start), "p_end": float(p_start) + 1.0,
            "v1": {"syn:0": _v1(syn["A"], rng)}, "v5_host": {"x": [0.0], "m": [True]}, "v5_fams": {}, "pairs": [], "dests": [], "flows": [], "beacon": [], "priv": 0, "tree_fams": [],
            "_syn": syn}


def signals(rng, attack, shifts):
    a = float(rng.normal() + (shifts["A"] if attack else 0.0))
    b = float(rng.normal() + (shifts["B"] if attack else 0.0))
    return {"A": a, "B": b, "C": a + 0.05 * float(rng.normal()), "N": float(rng.normal()), "D": 3.0 * a, "K": 1.0, "L": 1.0 if attack else 0.0,
            "S": float(rng.normal() + (1.0 if attack else 0.0))}


def make(seed=1, n_base=600, ben_blocks=20, ben_len=15, attack_runs=12, run_len=6, shifts=None):
    """-> (baseline windows, evaluation windows). Baseline and evaluation never overlap in time."""
    shifts = shifts or {"A": 1.5, "B": 1.5}
    rng = np.random.default_rng(seed)
    base = [_win(15.0 * i, "base", "baseline", "benign", 0.0, "none", signals(rng, False, shifts), rng) for i in range(n_base)]
    t = 15.0 * n_base + 3600.0
    ev = []
    for b in range(ben_blocks):
        p0 = t
        for _ in range(ben_len):
            ev.append(_win(t, "bp%d" % b, "benign_w%d" % (b % 3), "benign", p0, "none", signals(rng, False, shifts), rng))
            t += 15.0
        t += 300.0
    for r in range(attack_runs):
        p0 = t
        beh = "beh%d" % (r % 2)
        for _ in range(run_len):
            ev.append(_win(t, "r%d" % r, "sc_%s" % beh, "malicious", p0, beh, signals(rng, True, shifts), rng))
            t += 15.0
        t += 300.0
    return base, ev


def header(role, host, platform, events_sha, windows):
    t0, t1 = min(w["ws"] for w in windows), max(w["ws"] for w in windows) + 15.0
    return {"schema": RC.SCHEMA, "role": role, "host": host, "platform": platform, "window_s": 15.0, "t0": t0, "t1": t1, "n_windows": len(windows),
            "v1_schema": "syn", "v1_names": list(RC._v1_module().BEHAVIORAL_FEATURES), "v5_schema": "syn", "v5_names": [], "events": {"sha256": events_sha, "bytes": 1},
            "capture": {"sha256": "c" + events_sha, "bytes": 1}, "code_sha256": {}, "git_sha": "syn", "counts": {}, "split": "dev", "own_events_skipped": 0, "note": "SYNTHETIC"}


def write_cache(path, role, host, platform, events_sha, windows):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(header(role, host, platform, events_sha, windows), sort_keys=True) + "\n")
        for w in windows:
            fh.write(json.dumps(w, sort_keys=True) + "\n")


def expected_doc(digests, host="syn-host", platform="linux", **over):
    """SYNTHETIC expected-digest document in the schema expected_digests.py writes (placeholder provenance)."""
    doc = {"schema": "ghost.m42.expected.v1", "host": host, "platform": platform, "digests": dict(digests),
           "provenance": {k: {"source_file": "r.json", "source_sha256": "0" * 64, "json_path": "results[0].score_digest", "experiment": "e1", "host": host,
                              "platform": platform, "baseline_split": "blocks"} for k in digests}, "not_comparable": []}
    doc.update(over)
    return doc
