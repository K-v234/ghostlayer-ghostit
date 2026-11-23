"""Synthetic behavioural vectors for tests and simulations: benign activity lives near a low-dimensional manifold,
malicious activity does not. (Real features come from telemetry; this is only for proving the machinery.)"""
import numpy as np


def world(d=16, latent=3, seed=0):
    r = np.random.default_rng(seed)
    return r.normal(0, 1, (d, latent))


def benign(A, n, rng, noise=0.05):
    z = rng.normal(0, 1, (n, A.shape[1]))
    return z @ A.T + rng.normal(0, noise, (n, A.shape[0]))


def malicious(A, n, rng):
    d = A.shape[0]
    return rng.normal(0, 1.5, (n, d))
