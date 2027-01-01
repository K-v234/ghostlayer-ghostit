"""The observability-aware view of one platform's event stream.

The 17-feature vector is computed by the live `detection/behavioral/features.py`, loaded from its file and fed each event UNCHANGED, with the same windowing the research
caches use (15 s windows aligned to the first event, one window per entity = program name + uid, out-of-order events skipped). This module only WATCHES: it counts what
arrived, classifies each feature, and can mask the values of unavailable features. It never edits an event and never alters a value."""
from __future__ import annotations

import importlib.util
import os
import sys

from . import classify as K
from . import tally as T
from . import vocab as V

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
FEATURES_PATH = os.path.join(ROOT, "detection", "behavioral", "features.py")


def v1_module(path=FEATURES_PATH):
    """The live extractor, loaded from its file under a private module name (it is a flat module; nothing is imported into the live package namespace)."""
    name = "ghost_features_v1_m41e"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def entity_key(e):
    return "%s:%s" % (e.get("comm") or "unknown", e.get("uid") or 0)


class PlatformView:
    """Feed events (dicts with `ts` seconds and the agent's fields) in time order for ONE platform. Call finish() once."""

    def __init__(self, platform, window_s=V.WINDOW_S, v1=None, keep_vectors=False):
        self.platform, self.window_s = platform, window_s
        self.v1 = v1 or v1_module()
        self.tally = T.Tally(platform, self.v1)
        self.names = list(self.v1.BEHAVIORAL_FEATURES)
        self.nz = {n: 0 for n in self.names}
        self.rows = []
        self.windows = 0
        self.t0 = None
        self.skipped_out_of_order = 0
        self._cur, self._win = None, {}
        self.keep = keep_vectors
        self.vectors = []                      # [(window start, entity, 17 floats)] only when keep_vectors (tests)

    def feed(self, e):
        sec = e["ts"]
        if self.t0 is None:
            self.t0 = sec
        i = int((sec - self.t0) // self.window_s)
        if self._cur is not None and i < self._cur:
            self.skipped_out_of_order += 1
            return
        if self._cur is None or i != self._cur:
            if self._cur is not None:
                self._close()
            self._cur, self._win = i, {}
        ev = e if e.get("type") else dict(e, type=e.get("event_type"))
        key = entity_key(e)
        w = self._win.get(key)
        if w is None:
            w = self._win[key] = self.v1.FeatureWindow(entity_id=key, window_start=self.t0 + i * self.window_s, window_sec=self.window_s)
        w.add_event(ev)
        self.tally.observe(ev)

    def _close(self):
        for key, w in self._win.items():
            vec = w.to_vector()
            self.windows += 1
            if self.keep:
                self.vectors.append((self.t0 + self._cur * self.window_s, key, vec))
            if any(v > 0 for v in vec):
                self.rows.append(tuple(vec))
                for n, v in zip(self.names, vec):
                    if v > 0:
                        self.nz[n] += 1

    def finish(self):
        if self._cur is not None:
            self._close()
            self._cur, self._win = None, {}
        return K.classify_platform(self.tally, self.nz, self.windows, self.rows)
