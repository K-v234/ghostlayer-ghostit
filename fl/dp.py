"""Differential privacy on client updates (Tech Spec 10.2): clip the update to L2 norm C, add Gaussian noise
sigma = C * sqrt(2 ln(1.25/delta)) / epsilon (the Gaussian mechanism, valid for epsilon <= 1; larger epsilon is
accepted but then the bound is only indicative). Epsilon accumulates across rounds (basic composition): a client
refuses to take part once its budget is spent."""
import math

import numpy as np


class BudgetExhausted(Exception):
    pass


def sigma(clip_norm, epsilon, delta):
    if epsilon <= 0 or not (0 < delta < 1) or clip_norm <= 0:
        raise ValueError("epsilon, delta and clip_norm must be positive (delta < 1)")
    return clip_norm * math.sqrt(2.0 * math.log(1.25 / delta)) / epsilon


def clip(v, c):
    n = float(np.linalg.norm(v))
    return v if n <= c else v * (c / n)


def privatize(update, clip_norm, epsilon, delta, rng):
    """epsilon = math.inf disables noise (used only to measure what privacy costs)."""
    u = clip(np.asarray(update, dtype=np.float64), clip_norm)
    if math.isinf(epsilon):
        return u
    return u + rng.normal(0.0, sigma(clip_norm, epsilon, delta), size=u.shape)


class Budget:
    def __init__(self, total_epsilon, total_delta=1e-3):
        self.total_eps, self.total_delta = total_epsilon, total_delta
        self.spent_eps = self.spent_delta = 0.0

    def charge(self, epsilon, delta):
        if math.isinf(epsilon):
            return
        if self.spent_eps + epsilon > self.total_eps + 1e-12 or self.spent_delta + delta > self.total_delta + 1e-15:
            raise BudgetExhausted("privacy budget spent: %.3f of %.3f epsilon" % (self.spent_eps, self.total_eps))
        self.spent_eps += epsilon
        self.spent_delta += delta


def plan_central(n, dim, delta, rho=0.5, kappa=0.5, eps_floor=0.1, eps_cap=8.0):
    """Strongest epsilon a cohort of n participants can afford under central DP on the aggregate.
    The aggregate has sensitivity |ref|/(rho*n); the Gaussian noise vector has norm about sigma*sqrt(dim). Requiring that
    noise to stay below kappa * |ref| (it must not drown the signal) gives
        epsilon >= sqrt(2 ln(1.25/delta)) * sqrt(dim) / (rho * n * kappa).
    Returns epsilon = max(eps_floor, that), or None when it exceeds eps_cap: the cohort is too small for federation to
    be both useful and private, and the round must not run."""
    if n <= 0:
        return None
    need = math.sqrt(2.0 * math.log(1.25 / delta)) * math.sqrt(dim) / (rho * n * kappa)
    eps = max(eps_floor, need)
    return None if eps > eps_cap else eps


def min_cohort(dim, delta, epsilon, rho=0.5, kappa=0.5):
    """Smallest cohort for which plan_central would allow this epsilon."""
    return math.ceil(math.sqrt(2.0 * math.log(1.25 / delta)) * math.sqrt(dim) / (rho * kappa * epsilon))
