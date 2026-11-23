"""FLTrust Byzantine-robust aggregation. The server trains on the verified reference dataset to obtain a reference
update; each client update is scored by the cosine similarity to it (negative = pointing the wrong way = no weight),
rescaled to the reference norm (so a huge update cannot dominate), and the trust-weighted mean is applied."""
import numpy as np


class AllClientsRejected(Exception):
    pass


def cosine(a, b):
    na, nb = np.linalg.norm(a), np.linalg.norm(b)
    if na == 0 or nb == 0 or not np.isfinite(na) or not np.isfinite(nb):
        return 0.0
    return float(np.dot(a, b) / (na * nb))


def fltrust(updates, reference):
    """(aggregated update, trust scores). Raises AllClientsRejected if nobody earns any trust."""
    ref_norm = float(np.linalg.norm(reference))
    if ref_norm == 0 or not np.isfinite(ref_norm):
        raise AllClientsRejected("reference update is empty: refusing to aggregate")
    scores, scaled = [], []
    for u in updates:
        u = np.asarray(u, dtype=np.float64)
        s = max(0.0, cosine(u, reference))
        scores.append(s)
        n = np.linalg.norm(u)
        scaled.append(u * (ref_norm / n) if s > 0 and n > 0 else np.zeros_like(u))
    total = sum(scores)
    if total <= 0:
        raise AllClientsRejected("every client update was rejected as untrustworthy: refusing the model update")
    agg = sum((s / total) * u for s, u in zip(scores, scaled))
    return agg, scores


def fedavg(updates, weights=None):
    """Plain averaging: the baseline that FLTrust has to beat, kept for comparison only."""
    w = np.ones(len(updates)) if weights is None else np.asarray(weights, dtype=float)
    return sum((wi / w.sum()) * np.asarray(u, dtype=np.float64) for wi, u in zip(w, updates))


def fltrust_bounded(updates, reference, rho=0.5):
    """FLTrust with a hard cap on any one client's influence, so differential privacy can be applied to the AGGREGATE.
    aggregate = sum_i s_i * rescaled_update_i / (rho * N), with s_i in [0, 1] and every rescaled update of norm
    |reference|. The denominator is fixed by the cohort size, never by the data, so replacing ONE client's data moves
    the aggregate by at most  sensitivity = |reference| / (rho * N)  (exact, not an estimate).
    Untrusted clients simply contribute less. Returns (aggregate, scores, sensitivity)."""
    ref_norm = float(np.linalg.norm(reference))
    if ref_norm == 0 or not np.isfinite(ref_norm) or not updates:
        raise AllClientsRejected("reference update is empty or no updates: refusing to aggregate")
    scores, total = [], np.zeros(len(np.asarray(reference)))
    for u in updates:
        u = np.asarray(u, dtype=np.float64)
        s = max(0.0, cosine(u, reference))
        n = np.linalg.norm(u)
        scores.append(s)
        if s > 0 and n > 0:
            total += s * (ref_norm / n) * u
    if sum(scores) <= 0:
        raise AllClientsRejected("every client update was rejected as untrustworthy: refusing the model update")
    return total / (rho * len(updates)), scores, ref_norm / (rho * len(updates))
