"""Leaky integrate-and-fire reservoir (liquid-state machine). Pure numpy, deterministic for a given seed.
Input: one standardized feature vector per time bucket, held as a constant current for `substeps` sub-steps; neurons integrate with a
leak, spike at threshold and reset. Output per bucket: how many times each neuron spiked. State (membrane, last spikes) persists
across buckets, which is what gives the network temporal memory. Weights are fixed random (no gradient training)."""
import numpy as np

Z_CLIP = 6.0
V_FLOOR = -2.0


class Reservoir:
    def __init__(self, n_in, n=256, seed=7, leak=0.9, thr=1.0, substeps=10, density=0.1, rho=0.8, in_scale=0.6, in_density=0.3):
        rng = np.random.default_rng(seed)
        self.n_in, self.n, self.leak, self.thr, self.substeps = n_in, n, leak, thr, substeps
        self.W_in = rng.normal(0, in_scale, (n, n_in)) * (rng.random((n, n_in)) < in_density)
        W = rng.normal(0, 1, (n, n)) * (rng.random((n, n)) < density)
        r = float(np.max(np.abs(np.linalg.eigvals(W)))) if W.any() else 0.0
        self.W = W * (rho / r) if r > 0 else W
        self.reset()

    def reset(self):
        self.v = np.zeros(self.n)
        self.s = np.zeros(self.n)

    def step(self, z):
        """One bucket: z is a finite vector of length n_in. Returns spike counts (n,)."""
        I = self.W_in @ np.clip(z, -Z_CLIP, Z_CLIP)
        cnt = np.zeros(self.n)
        for _ in range(self.substeps):
            self.v = np.maximum(self.leak * self.v + I + self.W @ self.s, V_FLOOR)
            fired = self.v >= self.thr
            self.v = np.where(fired, 0.0, self.v)
            self.s = fired.astype(float)
            cnt += self.s
        return cnt

    def run(self, Z):
        return np.stack([self.step(z) for z in Z]) if len(Z) else np.zeros((0, self.n))
