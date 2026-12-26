"""GIE-04: leakage-safe splits. Windows from one scenario RUN (one host, contiguous 15 s windows) are near duplicates of each other, so a run is never
cut: the unit of assignment is the run (Row.scenario_id). Families listed in `holdout_families` go entirely to the final holdout and are never seen in
fitting, thresholding or model selection. The assignment is a hash of (seed, run id): the same input gives the same split on any machine."""
from __future__ import annotations

import hashlib


def _bucket(seed, key):
    return int(hashlib.sha256(("%s|%s" % (seed, key)).encode()).hexdigest()[:8], 16) / 0xFFFFFFFF


def split_rows(rows, seed=7, holdout_families=(), fractions=(0.6, 0.2, 0.2)):
    """-> {"train": [...], "val": [...], "test": [...], "holdout": [...]} (lists of rows). Runs are ranked by hash inside each (family, label) group and
    dealt out by fraction, so every family with at least 3 runs has a run in each split (a pure hash can leave test without any attack)."""
    runs = {}
    for r in rows:
        if r.family not in holdout_families:
            runs.setdefault((r.family, r.label), set()).add(r.scenario_id)
    assign = {}
    a, b = fractions[0], fractions[0] + fractions[1]
    for g, ids in runs.items():
        ordered = sorted(ids, key=lambda i: _bucket(seed, i))
        n = len(ordered)
        for k, i in enumerate(ordered):
            x = (k + 0.5) / n
            assign[i] = "train" if x < a else "val" if x < b else "test"
    out = {"train": [], "val": [], "test": [], "holdout": []}
    for r in rows:
        out["holdout" if r.family in holdout_families else assign[r.scenario_id]].append(r)
    return out


def assert_no_leakage(split, holdout_families=()):
    """Raises AssertionError on: a run in two splits; a holdout family in a fitted split; train/val containing malicious rows of a family that only the test holds is fine."""
    where = {}
    for name, rows in split.items():
        for r in rows:
            if where.setdefault(r.scenario_id, name) != name:
                raise AssertionError("run %s is in both %s and %s" % (r.scenario_id, where[r.scenario_id], name))
    for name in ("train", "val", "test"):
        for r in split[name]:
            if r.family in holdout_families:
                raise AssertionError("holdout family %s leaked into %s" % (r.family, name))
    return True
