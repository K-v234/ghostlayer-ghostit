"""Feed one Linux host's events (in time order) through the LIVE 17-feature extractor and the candidate extractor side by side.

The live extractor is loaded from its file under a private module name and is fed each event UNCHANGED, with the same windowing the research caches use (15 s windows aligned to
the first event, one window per entity = program name + uid, out-of-order events skipped). The candidates are computed from the same events. Nothing is edited."""
from __future__ import annotations

import importlib.util
import os
import sys

from . import extract as X
from . import vocab as V

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
FEATURES_PATH = os.path.join(ROOT, "detection", "behavioral", "features.py")


def v1_module(path=FEATURES_PATH):
    name = "ghost_features_v1_m43"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def entity_key(e):
    return "%s:%s" % (e.get("comm") or "unknown", e.get("uid") or 0)


class View:
    def __init__(self, window_s=V.WINDOW_S, v1=None, keep_vectors=False):
        self.window_s = window_s
        self.v1 = v1 or v1_module()
        self.v1_names = list(self.v1.BEHAVIORAL_FEATURES)
        self.names = self.v1_names + list(V.NAMES)          # column order: live features first, then the candidates
        self.cand_from = len(self.v1_names)
        self.t0 = None
        self._cur, self._win = None, {}
        self.windows = 0
        self.skipped = 0
        self.skipped_counts = X.WindowCounts(self.v1)
        self.totals = {k: 0 for k in X.WindowCounts.RAW}
        self.rows = []                    # windows with any non-zero value: tuple of len(names)
        self.nz = {n: 0 for n in self.names}
        self.entities = {n: set() for n in self.names}
        self.nonzero_values = {n: [] for n in self.names}
        self.v1_only_nonwrite = 0         # windows where live file_write_rate > 0 but none of its inputs is a real write
        self.v1_fwr_nonzero = 0
        self.keep = keep_vectors
        self.vectors = []                 # [(window start, entity, live vector, candidate values)] only when keep_vectors (tests)

    def feed(self, e):
        sec = e["ts"]
        if self.t0 is None:
            self.t0 = sec
        i = int((sec - self.t0) // self.window_s)
        ev = e if e.get("type") else dict(e, type=e.get("event_type"))
        if self._cur is not None and i < self._cur:
            self.skipped += 1
            self.skipped_counts.observe(ev)
            return
        if self._cur is None or i != self._cur:
            if self._cur is not None:
                self._close()
            self._cur, self._win = i, {}
        key = entity_key(e)
        w = self._win.get(key)
        if w is None:
            w = self._win[key] = (self.v1.FeatureWindow(entity_id=key, window_start=self.t0 + i * self.window_s, window_sec=self.window_s), X.WindowCounts(self.v1))
        w[0].add_event(ev)
        w[1].observe(ev)

    def _close(self):
        for key, (fw, wc) in self._win.items():
            vec = fw.to_vector()
            cv = wc.values(self.window_s)
            row = tuple(vec) + tuple(cv[n] for n in V.NAMES)
            self.windows += 1
            for k, v in wc.raw().items():
                self.totals[k] += v
            if self.keep:
                self.vectors.append((self.t0 + self._cur * self.window_s, key, vec, cv))
            if any(v > 0 for v in row):
                self.rows.append(row)
                for n, v in zip(self.names, row):
                    if v > 0:
                        self.nz[n] += 1
                        self.entities[n].add(key)
                        self.nonzero_values[n].append(v)
            if vec[self.v1_names.index("file_write_rate")] > 0:
                self.v1_fwr_nonzero += 1
                if wc.v1_write_like == 0:
                    self.v1_only_nonwrite += 1

    def finish(self):
        if self._cur is not None:
            self._close()
            self._cur, self._win = None, {}
