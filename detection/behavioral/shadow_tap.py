"""Shadow tap: scores every behavioural window a SECOND way (a candidate loaded from a JSON file) and only writes the comparison to a log.

Opt-in and inert: does nothing unless the file <dir>/ENABLED exists and at least one candidate model JSON is in <dir>.
It never changes a score, alert, baseline or action: the engine ignores its result, every call is wrapped so it can never raise into detection,
and it imports nothing from gcrf/, control/ or the alert path. A missing or unreadable model, an unknown platform or a degraded window is recorded as
`unavailable` (never as 0). Platform comes from the owner's <dir>/platforms file ("machine=linux,machine2=windows"), never guessed from events.
The tap keeps its own HOST-scope feature window per machine (features_v2.WindowV4, 15 s like the lab datasets) next to the engine's per-entity v1 windows, and records the engine's own scores for the same period (active_max, active_alerts)."""
from __future__ import annotations

import json
import os
import time

try:
    from .features_v2 import WindowV4
except ImportError:                                  # imported as a top-level module (tests, scripts)
    from features_v2 import WindowV4

_NAMES = {"ghost.behaviour.v2": 16, "ghost.behaviour.v3": 17, "ghost.behaviour.v4": 18}


def _load_models(spec):
    out = {}
    for path in [p.strip() for p in (spec or "").split(",") if p.strip()]:
        try:
            with open(path, encoding="utf-8") as fh:
                m = json.load(fh)
            if m.get("kind") == "ghost.shadow_candidate.v1" and m.get("platform") in ("linux", "windows"):
                out[m["platform"]] = m
        except (OSError, ValueError):
            continue
    return out


def _contrib(m, values, observed, names):
    """-> [(z_over_ref, name, value, median)] for every usable observed feature, largest first."""
    out = []
    for j, name in enumerate(names):
        if j >= len(m["med"]) or not m["usable"][j] or not observed.get(name):
            continue
        v = values.get(name, 0.0)
        out.append((abs((v - m["med"][j]) / m["scale"][j]) / m["ref"][j], name, v, m["med"][j]))
    out.sort(reverse=True)
    return out


def _score(m, values, observed, names):
    c = _contrib(m, values, observed, names)
    return c[0][0] if c else None


class ShadowTap:
    """Directory layout (default /shadow, GHOST_SHADOW_DIR overrides): *.json candidate models, `platforms` (one line `machine=linux,machine2=windows`),
    `ENABLED` (the kill switch: delete this file and the tap stops within 5 s, no redeploy), `shadow_log.jsonl` (output)."""

    def __init__(self, directory=None, window_sec=15.0, max_mb=50.0):
        self.dir = directory or os.environ.get("GHOST_SHADOW_DIR") or "/shadow"
        self.log_path = os.path.join(self.dir, "shadow_log.jsonl")
        self.window_sec, self.cap = window_sec, int(max_mb * 1048576)
        self.models, self.platforms, self._sig, self._checked, self._on = {}, {}, None, 0.0, False
        self._w, self._stat, self._machine_of = {}, {}, {}
        try:                                  # optional second shadow scorer (spiking-reservoir model); its own log, its own kill switch
            try:
                from .snn_shadow import SnnShadow
            except ImportError:               # imported as a top-level module (tests, scripts)
                from snn_shadow import SnnShadow
            self.snn = SnnShadow(self.dir)
        except Exception:
            self.snn = None

    @property
    def enabled(self):
        now = time.time()
        if now - self._checked >= 5.0:
            self._checked = now
            try:
                self._on = os.path.exists(os.path.join(self.dir, "ENABLED"))
                if self._on:
                    names = sorted(f for f in os.listdir(self.dir) if f.endswith(".json") or f == "platforms")
                    sig = tuple((f, os.path.getmtime(os.path.join(self.dir, f))) for f in names)
                    if sig != self._sig:
                        self._sig = sig
                        self.models = _load_models(",".join(os.path.join(self.dir, f) for f in names if f.endswith(".json")))
                        try:
                            with open(os.path.join(self.dir, "platforms"), encoding="utf-8") as fh:
                                self.platforms = dict(kv.strip().split("=", 1) for kv in fh.read().replace("\n", ",").split(",") if "=" in kv)
                        except OSError:
                            self.platforms = {}
                else:
                    self._w.clear(); self._stat.clear()
            except Exception:
                self._on = False
        return self._on and bool(self.models)

    def add(self, entity_id, event):
        """Events are grouped by MACHINE (host scope, like the lab datasets the candidate was fitted on), not by the engine's per-process entities."""
        if self.snn is not None:
            try:
                self._machine_of[entity_id] = str(event.get("machine_id") or "")
                self.snn.add(event)
            except Exception:
                pass
        if not self.enabled:
            return
        try:
            mach = str(event.get("machine_id") or "")
            self._machine_of[entity_id] = mach
            now = time.time()
            w = self._w.get(mach)
            if w is not None and now - w.window_start >= self.window_sec:
                self._close(mach, now)
                w = None
            if w is None:
                w = self._w[mach] = WindowV4(entity_id=mach, platform=self.platforms.get(mach, "unknown"), window_start=now, window_sec=self.window_sec)
                self._stat[mach] = {"active_max": 0.0, "alerts": 0, "entities": set()}
            e = dict(event)
            if "ts" in event and "ts_agent" not in e:
                e["ts_agent"] = event.get("ts")   # the agent's own event time: net_gap_cv needs it (only differences are used). Without it the feature was never observed live (LC-23)
            e["ts"] = now            # the agent clock is boot-relative on Linux (LC-06); the lab builder used platform receive time too
            w.add_event(e)
        except Exception:
            pass

    def note(self, entity_id, active_score, alerted):
        """The engine's own result for one of its per-entity windows. Recorded next to the candidate score; never read back."""
        if self.snn is not None:
            try:
                self.snn.note(self._machine_of.get(entity_id, ""), active_score, alerted)
            except Exception:
                pass
        if not self.enabled:
            return
        try:
            st = self._stat.get(self._machine_of.get(entity_id, ""))
            if st is not None:
                a = float(active_score)
                if a == a and a > st["active_max"]:
                    st["active_max"] = a
                st["alerts"] += 1 if alerted else 0
                st["entities"].add(entity_id)
        except Exception:
            pass

    def _close(self, mach, now):
        w, st = self._w.pop(mach, None), self._stat.pop(mach, None)
        if w is None:
            return
        w.window_sec = max(self.window_sec, now - w.window_start)
        rec = {"t": now, "machine": mach, "platform": w.platform, "active_max": st["active_max"], "active_alerts": st["alerts"],
               "active_entities": len(st["entities"]), "candidate": None, "status": "unavailable"}
        m = self.models.get(w.platform)
        if m is not None:
            values, observed, quality = w.compute()
            names = list(values.keys())[: _NAMES.get(m["schema"], 0)]
            rec["model"] = m["model_id"]
            if quality:
                rec["quality"] = list(quality)
            else:
                c = _contrib(m, values, observed, names)
                if c:
                    rec.update(candidate=round(c[0][0], 6), status="ok", flag=bool(c[0][0] >= m["threshold"]),
                               top=[[n, round(v, 4), round(md, 4), round(z, 3)] for z, n, v, md in c[:3]],
                               unobserved=[n for n in names if not observed.get(n)])
        self._write(rec)

    def _write(self, rec):
        try:
            if os.path.exists(self.log_path) and os.path.getsize(self.log_path) > self.cap:
                os.replace(self.log_path, self.log_path + ".1")
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")
        except OSError:
            pass
