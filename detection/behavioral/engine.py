"""
Ghost IT — C2: Behavioral AI Engine

Combines:
  - 17-feature EWMA per-entity baseline
  - Isolation Forest anomaly scoring
  - Dual baseline (entity 60% + population 40%)
  - Behavioral anchor invariants (override ML)
  - Per-entity 15-second sliding windows

Copyright (c) 2026 Ghost Layer Technologies. All rights reserved.
"""
from __future__ import annotations
import time
import json
import socket
import logging
import threading
from dataclasses import dataclass
from typing import Optional
from collections import defaultdict

from .features    import FeatureWindow, BEHAVIORAL_FEATURES
from .baseline    import EntityBaseline
from .isolation_forest import GhostIsolationForest
from .anchors     import AnchorChecker, InvariantViolation, severity_for
from .cross_entity import cross_entity_auditor, psi_detector
from .cade        import CADEDriftDetector, DriftType
try:
    from . import review_log
except ImportError:                       # optional opt-in logger: a missing file must never stop detection (it did on 28 Dec: the module was not in the container)
    review_log = None
try:
    from .shadow_tap import ShadowTap
except Exception:                         # optional, opt-in: a missing or broken tap must never stop detection
    ShadowTap = None

log = logging.getLogger(__name__)

# Thresholds
ANOMALY_SCORE_ALERT    = 0.65  # Alert
ANOMALY_SCORE_CRITICAL = 0.85  # Critical


_MAX_ENTITIES = int(__import__("os").environ.get("GHOST_BEHAVIORAL_MAX_ENTITIES", "5000"))


@dataclass
class BehavioralAlert:
    entity_id:      str
    score:          float
    severity:       str   # medium | high | critical
    feature_scores: dict
    top_features:   list[str]
    source:         str   # "ml" | "invariant"
    invariant_name: Optional[str] = None
    rationale:      Optional[str] = None

    def to_event(self) -> dict:
        return {
            "ts":      int(time.time_ns()),
            "pid":     0,
            "ppid":    0,
            "uid":     0,
            "gid":     0,
            "comm":    f"behavioral-ai:{self.entity_id}",
            "type":    "behavioral_anomaly",
            "score":   int(self.score * 100),
            "alert":   self.severity in ("high", "critical"),
            "reasons": [
                f"behavioral:{self.severity}",
                f"source:{self.source}",
                f"score:{self.score:.3f}",
            ] + (
                [f"invariant:{self.invariant_name}"] if self.invariant_name else []
            ) + [f"top:{f}" for f in self.top_features[:3]],
            "file":    self.rationale or f"Behavioral anomaly score={self.score:.3f}",
            "daddr":   None,
            "dport":   None,
        }


class BehavioralAIEngine:
    """
    C2 — Behavioral AI Engine.

    One instance handles all entities.
    Thread-safe — can be called from multiple threads.
    """
    _shadow_tap = None      # class default so an engine built without __init__ (tests) still works; __init__ sets the real tap

    def __init__(self, pipeline_host: str = "127.0.0.1",
                 pipeline_port: int = 9000,
                 window_sec: float = 15.0):
        self.pipeline_host = pipeline_host
        self.pipeline_port = pipeline_port
        import os as _os
        # The raw-TCP copy of every alert to the legacy pipeline is OFF by default: detection/engine.py already
        # publishes BAI001 alerts on the durable alert path, and 127.0.0.1:9000 does not exist in the detection container.
        self._tcp_forward = _os.environ.get("GHOST_B001_TCP_FORWARD", "0") == "1"
        self.alert_sink = None   # callable(dict) for alerts with no other durable path (cross-entity audit)
        self.window_sec    = window_sec
        try:
            self._shadow_tap = ShadowTap(window_sec=window_sec) if ShadowTap else None
        except Exception:
            self._shadow_tap = None

        # Per-entity state
        self._windows:   dict[str, FeatureWindow]   = {}
        self._baselines: dict[str, EntityBaseline]  = {}
        self._checkers:  dict[str, AnchorChecker]   = {}
        self._cade:      dict[str, CADEDriftDetector] = {}
        self._ident:     dict[str, tuple] = {}   # entity -> (customer, machine), for the opt-in review log only
        self._lock       = threading.Lock()

        # Shared Isolation Forest (global model)
        self._iso_forest = GhostIsolationForest()
        self.stats_unlearned = 0   # AI-04: alerted windows kept out of training

        log.info("C2 Behavioral AI Engine initialized")
        # C2: Start cross-entity auditor (60s interval)
        cross_entity_auditor.set_alert_callback(self._forward_dict)
        cross_entity_auditor.run_periodic(interval_sec=60)
        # C2: Start PSI drift detector (weekly = 604800s, use 3600s for V0 testing)
        psi_detector.run_weekly(interval_sec=3600)
        log.info("C2 cross-entity auditor + PSI drift detector started")

    def process_event(self, event: dict) -> Optional[BehavioralAlert]:
        """
        Process a single event.
        Returns BehavioralAlert if anomaly detected, None otherwise.
        """
        # Alert pseudo-events (comm "detection:<rule>") are our own output, not host behaviour: never learn them as entities.
        if event.get("type") == "detection" or str(event.get("comm", "")).startswith("detection:"):
            return None
        entity_id = self._entity_id(event)

        with self._lock:
            # Ensure entity state exists
            if entity_id not in self._windows:
                # Bound per-entity state: evict the oldest entity (dicts keep insertion order) once the cap is reached.
                while len(self._windows) >= _MAX_ENTITIES:
                    old = next(iter(self._windows))
                    for d in (self._windows, self._baselines, self._checkers, self._cade, self.__dict__.get("_ident", {})):
                        d.pop(old, None)
                self._windows[entity_id]   = FeatureWindow(
                    entity_id=entity_id,
                    window_sec=self.window_sec,
                )
                self._baselines[entity_id] = EntityBaseline(entity_id)
                self.__dict__.setdefault("_ident", {})[entity_id] = (str(event.get("customer_id") or ""), str(event.get("machine_id") or ""))
                self._checkers[entity_id]  = AnchorChecker(entity_id)
                self._cade[entity_id]      = CADEDriftDetector(
                    entity_id,
                    feature_names=BEHAVIORAL_FEATURES,
                )

            window   = self._windows[entity_id]
            baseline = self._baselines[entity_id]
            checker  = self._checkers[entity_id]

            # Check invariants first — override ML
            violations = checker.check(event)
            if violations:
                v     = violations[0]
                alert = BehavioralAlert(
                    entity_id      = entity_id,
                    score          = 1.0,
                    severity       = severity_for(v),
                    feature_scores = {},
                    top_features   = [],
                    source         = "invariant",
                    invariant_name = v.invariant_name,
                    rationale      = v.rationale,
                )
                self._forward(alert)
                return alert

            # Add to window
            window.add_event(event)
            if self._shadow_tap is not None:
                self._shadow_tap.add(entity_id, event)       # shadow only: a second score is logged, nothing here reads it

            # Flush window if expired
            if window.is_expired:
                alert = self._flush_window(entity_id, window, baseline)
                self._windows[entity_id] = FeatureWindow(
                    entity_id=entity_id,
                    window_sec=self.window_sec,
                )
                if alert:
                    self._forward(alert)
                return alert

        return None

    def _flush_window(
        self,
        entity_id: str,
        window: FeatureWindow,
        baseline: EntityBaseline,
    ) -> Optional[BehavioralAlert]:
        """Compute features, score, and return alert if threshold crossed."""
        fv = window.compute()

        # C2 CADE: check for adversarial drift
        cade = self._cade.get(entity_id)
        if cade:
            drift = cade.add_window(fv)
            if drift and drift.type == DriftType.ADVERSARIAL:
                alert = BehavioralAlert(
                    entity_id      = entity_id,
                    score          = 1.0,
                    severity       = "critical",
                    feature_scores = {},
                    top_features   = drift.drifting_features,
                    source         = "cade",
                    rationale      = drift.recommendation,
                )
                if self._shadow_tap is not None:
                    self._shadow_tap.note(entity_id, 1.0, True)
                self._forward(alert)
                return alert

        # Combined anomaly score
        combined_score = baseline.anomaly_score(fv)
        iso_score      = self._iso_forest.score_primary(fv)
        self._iso_forest.shadow_compare(fv, iso_score, combined_score, ANOMALY_SCORE_ALERT)

        # Weighted combination per spec
        if iso_score > 0:
            final_score = 0.7 * combined_score + 0.3 * iso_score
        else:
            final_score = combined_score

        # C2: Cross-entity audit — record this entity's score
        cross_entity_auditor.record(entity_id, final_score)

        # AI-04: a window that is itself an alert is never learned from. Without a reviewed benign verdict it could be an
        # attacker teaching the model that the attack is normal. Only windows below the alert threshold feed the forest,
        # the drift statistics and the entity baseline; an alerted window gets its z-scores read without changing the baseline.
        anomalous = final_score >= ANOMALY_SCORE_ALERT
        # Opt-in (GHOST_REVIEW_LOG): keep every window, alerted or not, with its identity, so a later human verdict can be joined to it. Learns nothing.
        _cust, _mach = self.__dict__.get("_ident", {}).get(entity_id, ("", ""))
        if review_log is not None:
            review_log.log_window(entity_id, fv, final_score, anomalous, _cust, _mach)
        if self._shadow_tap is not None:
            self._shadow_tap.note(entity_id, final_score, anomalous)
        if anomalous:
            self.stats_unlearned += 1
            z_scores = {f: baseline.trackers[f].peek(v) for f, v in fv.items() if f in baseline.trackers}
        else:
            self._iso_forest.add_sample(fv)
            psi_detector.add_sample([float(fv.get(n, 0.0) or 0.0) for n in BEHAVIORAL_FEATURES])
            z_scores = baseline.update(fv)

        if not anomalous:
            return None

        # Find top anomalous features
        top = sorted(z_scores.items(), key=lambda x: x[1], reverse=True)
        top_features = [f for f, _ in top[:5]]

        severity = "critical" if final_score >= ANOMALY_SCORE_CRITICAL else "high"

        log.warning(
            f"BEHAVIORAL ANOMALY [{severity.upper()}] "
            f"entity={entity_id} score={final_score:.3f} "
            f"top={top_features[:3]}"
        )

        return BehavioralAlert(
            entity_id      = entity_id,
            score          = final_score,
            severity       = severity,
            feature_scores = z_scores,
            top_features   = top_features,
            source         = "ml",
            rationale      = f"Behavioral anomaly: {', '.join(top_features[:3])}",
        )

    def _forward_dict(self, alert_dict: dict):
        """Forward a plain dict alert to pipeline (used by cross-entity auditor)."""
        sink = getattr(self, "alert_sink", None)
        if sink is not None:
            try:
                sink(alert_dict)
            except Exception as ex:
                log.error(f"cross-entity alert not published: {ex}")
            return
        if not getattr(self, "_tcp_forward", False):
            log.error("cross-entity alert dropped: no alert sink and the legacy TCP forward is off")
            return
        payload = (json.dumps([alert_dict]) + "\n").encode()
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(2)
            s.connect((self.pipeline_host, self.pipeline_port))
            s.sendall(payload)
            s.close()
        except OSError as ex:
            log.error(f"Pipeline unavailable (cross-entity): {ex}")

    def _entity_id(self, event: dict) -> str:
        """Entity ID = [customer:machine:]comm:uid. Tenant/machine are included when the event carries them,
        so endpoints of different customers no longer share one baseline per program name."""
        comm = event.get("comm", "unknown")
        uid  = event.get("uid", 0)
        cust = str(event.get("customer_id") or "")
        mach = str(event.get("machine_id") or "")
        prefix = f"{cust}:{mach}:" if (cust or mach) else ""
        return f"{prefix}{comm}:{uid}"

    def _forward(self, alert: BehavioralAlert):
        """Queue the alert for a background sender. Never blocks the detection loop:
        a slow or refusing pipeline used to stall every cycle for up to 2 s per alert."""
        if not getattr(self, "_tcp_forward", False):
            return   # legacy raw-TCP copy is opt-in (GHOST_B001_TCP_FORWARD=1)
        payload = (json.dumps([alert.to_event()]) + "\n").encode()
        q = self.__dict__.get("_fwd_q")
        if q is None:
            import collections, threading
            q = self._fwd_q = collections.deque(maxlen=5000)
            self._fwd_dropped = 0
            threading.Thread(target=self._fwd_loop, daemon=True, name="b001-forward").start()
        if len(q) == q.maxlen:
            self._fwd_dropped += 1   # bounded: the oldest queued copy is evicted (the alert itself is also published on the durable alert path)
        q.append(payload)

    def _fwd_loop(self):
        import time as _t
        q, last_err = self._fwd_q, 0.0
        while True:
            if not q:
                _t.sleep(0.05)
                continue
            batch = []
            while q and len(batch) < 200:
                try:
                    batch.append(q.popleft())
                except IndexError:
                    break
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(2)
                s.connect((self.pipeline_host, self.pipeline_port))
                s.sendall(b"".join(batch))
                s.close()
            except OSError as ex:
                for b in reversed(batch):
                    q.appendleft(b)
                if _t.time() - last_err > 10:
                    last_err = _t.time()
                    log.error(f"Pipeline unavailable: {ex} (queued={len(q)} dropped={self._fwd_dropped}); retrying")
                _t.sleep(1)
