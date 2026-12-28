"""SNN shadow scorer: scores each machine's 10-second buckets with a spiking-reservoir model, writes the score to its own log, and does
nothing else. It never changes a score, an alert, a threshold or a model the live detector uses, and it imports nothing from gcrf, control
or alert code. Off unless <dir>/ENABLED exists (the same kill switch as the shadow tap) AND <dir>/snn/model.json + model.npz exist AND
<dir>/snn/machines names the machine ids it may score (a model fitted on one machine is not applied to any other). Never raises.

Bucket rule (the same as the offline evaluation in snn/evaluate.py, so training and live agree):
  * a bucket is 10 s of platform receive time; only buckets that contain events are scored;
  * the reservoir state is reset when more than MAX_GAP buckets passed with no event (agent off, restart);
  * features are the model's own list: its event types, `other` (all remaining types), `_uniq_comm`, `_uniq_pid`.
Counting: model meta `count_mode` is `rows` (one per event row, as the first model was fitted) or `coalesced` (an event the agent merged
counts for the n it stands for). Output: <dir>/snn/snn_shadow_log.jsonl, one JSON object per scored bucket."""
from __future__ import annotations

import copy
import json
import os
import sys
import time

BUCKET = 10
MAX_GAP = 6


def _numpy_model():
    try:
        from snn.model import ModelError, SNNModel
    except ImportError:
        root = os.environ.get("GHOST_SNN_PATH") or "/app"
        if root not in sys.path:
            sys.path.insert(0, root)
        from snn.model import ModelError, SNNModel
    return SNNModel, ModelError


class SnnShadow:
    def __init__(self, directory, max_mb=20.0):
        self.base = directory
        self.dir = os.path.join(directory, "snn")
        self.log_path = os.path.join(self.dir, "snn_shadow_log.jsonl")
        self.cap = int(max_mb * 1048576)
        self._checked, self._on, self._sig = 0.0, False, None
        self.model = self.meta = None
        self.machines = set()
        self._m = {}           # machine -> state
        self.error = None

    # ---- loading --------------------------------------------------------------------------------------
    def _reload(self):
        self.model = self.meta = None
        self.machines = set()
        self._m.clear()
        stem = os.path.join(self.dir, "model")
        try:
            side = json.load(open(stem + ".json", encoding="utf-8"))
            meta = side.get("meta") or {}
            feats = list(meta.get("features") or [])
            thr = meta.get("threshold")
            if len(feats) < 4 or feats[-3:] != ["other", "_uniq_comm", "_uniq_pid"] or not isinstance(thr, (int, float)):
                raise ValueError("model meta needs features (ending other,_uniq_comm,_uniq_pid) and a numeric threshold")
            SNNModel, _ = _numpy_model()
            self.model = SNNModel.load(stem, n_in=len(feats))
            self.meta = {"features": feats, "threshold": float(thr), "count_mode": meta.get("count_mode", "rows"),
                         "version": side.get("version"), "sha": str(side.get("sha256", ""))[:16]}
            with open(os.path.join(self.dir, "machines"), encoding="utf-8") as fh:
                self.machines = {m.strip() for m in fh.read().replace(",", "\n").split("\n") if m.strip()}
            self.error = None
        except Exception as e:                      # a bad model means "off", never a crash
            self.model = self.meta = None
            self.error = "%s: %s" % (type(e).__name__, str(e)[:120])

    @property
    def enabled(self):
        now = time.time()
        if now - self._checked >= 5.0:
            self._checked = now
            try:
                on = os.path.exists(os.path.join(self.base, "ENABLED")) and os.path.isdir(self.dir)
                if on:
                    sig = tuple((f, os.path.getmtime(os.path.join(self.dir, f))) for f in ("model.json", "model.npz", "machines")
                                if os.path.exists(os.path.join(self.dir, f)))
                    if sig != self._sig:
                        self._sig = sig
                        self._reload()
                else:
                    self._m.clear()
                self._on = on
            except Exception:
                self._on = False
        return self._on and self.model is not None and bool(self.machines)

    # ---- scoring --------------------------------------------------------------------------------------
    def add(self, event, now=None):
        if not self.enabled:
            return
        try:
            mach = str(event.get("machine_id") or "")
            if mach not in self.machines:
                return
            now = time.time() if now is None else now
            b = int(now // BUCKET)
            st = self._m.get(mach)
            if st is None:
                st = self._m[mach] = {"b": b, "prev": None, "model": copy.deepcopy(self.model), "types": {}, "comm": set(), "pid": set(),
                                      "live_max": 0.0, "live_alerts": 0, "scored": 0}
            if b != st["b"]:
                self._close(mach, st)
                st["b"] = b
            t = str(event.get("type") or event.get("event_type") or "")
            w = 1
            if self.meta["count_mode"] == "coalesced":
                try:
                    w = max(1, int(event.get("coalesced") or 1))
                except (TypeError, ValueError):
                    w = 1
            st["types"][t] = st["types"].get(t, 0) + w
            if event.get("comm") is not None:
                st["comm"].add(str(event.get("comm")))
            if event.get("pid") is not None:
                st["pid"].add(str(event.get("pid")))
        except Exception:
            pass

    def note(self, machine, score, alerted):
        """The live detector's own result for this machine, recorded next to the SNN score. Never read back."""
        if not self.enabled:
            return
        try:
            st = self._m.get(str(machine))
            if st is not None:
                a = float(score)
                if a == a and a > st["live_max"]:
                    st["live_max"] = a
                st["live_alerts"] += 1 if alerted else 0
        except Exception:
            pass

    def _close(self, mach, st):
        try:
            if not st["types"]:
                return
            import numpy as np
            feats = self.meta["features"]
            known = feats[:-3]
            x = [float(st["types"].get(f, 0)) for f in known]
            other = float(sum(v for k, v in st["types"].items() if k not in set(known)))
            x += [other, float(len(st["comm"])), float(len(st["pid"]))]
            if st["prev"] is not None and st["b"] - st["prev"] > MAX_GAP:
                st["model"].res.reset()
            st["prev"] = st["b"]
            t0 = time.perf_counter()
            sc = st["model"].score_step(np.asarray(x, dtype=float))
            ms = (time.perf_counter() - t0) * 1000
            ok = sc == sc and sc != float("inf")
            rec = {"t": st["b"] * BUCKET, "machine": mach, "model": self.meta["version"], "sha": self.meta["sha"],
                   "events": int(sum(st["types"].values())), "live_max": st["live_max"], "live_alerts": st["live_alerts"],
                   "cost_ms": round(ms, 3)}
            if ok:
                rec.update(score=round(float(sc), 6), threshold=self.meta["threshold"], flag=bool(sc >= self.meta["threshold"]), status="ok")
            else:
                rec.update(score=None, status="unavailable")
            self._write(rec)
        except Exception:
            pass
        finally:
            st["types"], st["comm"], st["pid"] = {}, set(), set()
            st["live_max"], st["live_alerts"] = 0.0, 0

    def _write(self, rec):
        try:
            if os.path.exists(self.log_path) and os.path.getsize(self.log_path) > self.cap:
                os.replace(self.log_path, self.log_path + ".1")
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")
        except OSError:
            pass
