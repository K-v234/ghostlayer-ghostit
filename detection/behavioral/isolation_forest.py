"""
Ghost IT — C2: Isolation Forest Anomaly Scorer

Trains incrementally on behavioral feature vectors.
Exported to ONNX for <5ms inference (C8 requirement).

Copyright (c) 2026 Ghost Layer Technologies. All rights reserved.
"""
from __future__ import annotations
import os
import logging
import threading
import numpy as np
from typing import Optional
from sklearn.ensemble import IsolationForest
from .features import BEHAVIORAL_FEATURES

log = logging.getLogger(__name__)

MODEL_PATH = os.path.expanduser("~/ghostlayer/data/models/isolation_forest.pkl")


class GhostIsolationForest:
    """
    Isolation Forest wrapper for Ghost IT behavioral anomaly detection.

    Training: batch mode on accumulated windows.
    Inference: single vector, target <5ms.
    """

    def __init__(self, contamination: float = 0.05,
                 n_estimators: int = 100):
        self.contamination = contamination
        self.n_estimators  = n_estimators
        self.model: Optional[IsolationForest] = None
        self.training_data: list[list[float]] = []
        self.min_samples = 50  # Need 50 windows before training
        self._train_lock = threading.Lock()
        self._training = False
        self._load()
        self._shadow_on = (os.environ.get("GHOST_ONNX_SHADOW") == "1" and os.environ.get("GHOST_ONNX_SCORING") != "1")
        self._sh = None

    def add_sample(self, feature_vector: dict[str, float]):
        """Add a feature vector to training buffer."""
        self._log_vector(feature_vector)
        vec = [feature_vector.get(f, 0.0) for f in BEHAVIORAL_FEATURES]
        # Cap training buffer at 5000 samples
        added = False
        if len(self.training_data) < 5000:
            self.training_data.append(vec)
            added = True
        # Auto-train only at milestones
        milestones = {100, 250, 500, 1000, 2500, 5000}
        # Only at the moment a milestone is reached: a full buffer stays at 5000, which used to retrain on EVERY window
        if added and len(self.training_data) in milestones:
            self.train_async()

    def train(self):
        """Train Isolation Forest on accumulated data."""
        if len(self.training_data) < self.min_samples:
            log.debug(f"Not enough samples ({len(self.training_data)}/{self.min_samples})")
            return

        X = np.array(list(self.training_data), dtype=np.float32)
        fitted = IsolationForest(
            n_estimators  = self.n_estimators,
            contamination = self.contamination,
            random_state  = 42,
            n_jobs        = 1,
        )
        fitted.fit(X)
        self.model = fitted  # swapped in only once fitted: scoring never sees a half-trained model
        log.info(f"Isolation Forest trained on {len(X)} samples")
        self._save()

    def _log_vector(self, fv):
        """Opt-in (GHOST_FV_LOG=<file>): append the 17 numeric features of a window, bounded by GHOST_FV_LOG_MAX_MB with one
        rotation, as training data for an offline-trained signed model. Never raises."""
        path = os.environ.get("GHOST_FV_LOG")
        if not path:
            return
        try:
            import json, time
            cap = int(float(os.environ.get("GHOST_FV_LOG_MAX_MB", "50")) * 1048576)
            try:
                if os.path.getsize(path) > cap:
                    os.replace(path, path + ".1")
            except OSError:
                pass
            # GIE-01: the legacy {ts, v} fields stay (older readers keep working) plus the versioned fields and an observed mask.
            # A feature missing from fv is written as NOT observed, not as an observed 0.0.
            from .feature_record import writer_record      # same package, so it ships in the detection image
            rec = writer_record(fv, time.time(), os.environ.get("GHOST_FV_SAMPLE_KIND", "observed"))
            with open(path, "a") as fh:
                fh.write(json.dumps(rec) + "\n")
        except Exception:
            pass

    def shadow_compare(self, fv, sk_score, combined, threshold):
        """Log-only: score the same vector with the signed ONNX model and record how the two would differ.
        Never raises and never changes a score or an alert."""
        if not self._shadow_on:
            return
        try:
            import time
            rt = getattr(self, "_onnx_runtime", None)
            if rt is None:
                from inference.runtime import GhostONNXRuntime
                rt = self._onnx_runtime = GhostONNXRuntime(os.environ.get("GHOST_ONNX_MODEL", "isolation_forest"))
            r = rt.infer([fv.get(f, 0.0) for f in BEHAVIORAL_FEATURES])
            if self._sh is None:
                self._sh = {"t0": time.time(), "n": 0, "unavail": 0, "sx": 0.0, "sy": 0.0, "sxx": 0.0, "syy": 0.0,
                            "sxy": 0.0, "ad": 0.0, "both": 0, "only_sk": 0, "only_on": 0}
            s = self._sh
            if not r.get("available"):
                s["unavail"] += 1
                return
            on = float(r["score"])
            fin_sk = 0.7 * combined + 0.3 * sk_score if sk_score > 0 else combined
            fin_on = 0.7 * combined + 0.3 * on if on > 0 else combined
            a_sk, a_on = fin_sk >= threshold, fin_on >= threshold
            s["n"] += 1
            s["sx"] += sk_score; s["sy"] += on; s["sxx"] += sk_score * sk_score; s["syy"] += on * on; s["sxy"] += sk_score * on
            s["ad"] += abs(sk_score - on)
            if a_sk and a_on: s["both"] += 1
            elif a_sk: s["only_sk"] += 1
            elif a_on: s["only_on"] += 1
            if time.time() - s["t0"] >= 60 and s["n"]:
                n = s["n"]
                vx = s["sxx"] / n - (s["sx"] / n) ** 2
                vy = s["syy"] / n - (s["sy"] / n) ** 2
                cov = s["sxy"] / n - (s["sx"] / n) * (s["sy"] / n)
                corr = cov / ((vx * vy) ** 0.5) if vx > 1e-12 and vy > 1e-12 else float("nan")
                log.info("[onnx-shadow] n=%d mean_sklearn=%.3f mean_onnx=%.3f corr=%.3f mean_abs_diff=%.3f alert_both=%d only_sklearn=%d only_onnx=%d unavailable=%d",
                         n, s["sx"] / n, s["sy"] / n, corr, s["ad"] / n, s["both"], s["only_sk"], s["only_on"], s["unavail"])
                self._sh = None
        except Exception as e:
            try:
                log.debug("onnx shadow error: %s", e)
            except Exception:
                pass

    def score_primary(self, feature_vector: dict[str, float]) -> float:
        """Live scoring entry point. GHOST_ONNX_SCORING=1 uses the signed ONNX model (falls back to sklearn); default is sklearn."""
        if os.environ.get("GHOST_ONNX_SCORING") == "1":
            return self.score_onnx(feature_vector)
        return self.score(feature_vector)

    def score_onnx(self, feature_vector: dict[str, float]) -> float:
        """Score via ONNX runtime if available — faster, signed model."""
        try:
            import sys
            _root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            if _root not in sys.path:
                sys.path.insert(0, _root)
            from inference.runtime import GhostONNXRuntime
            if not hasattr(self, '_onnx_runtime'):
                self._onnx_runtime = GhostONNXRuntime(os.environ.get("GHOST_ONNX_MODEL", "isolation_forest"))
            vec = [feature_vector.get(f, 0.0) for f in __import__(
                'detection.behavioral.features',
                fromlist=['BEHAVIORAL_FEATURES']
            ).BEHAVIORAL_FEATURES]
            result = self._onnx_runtime.infer(vec)
            if result["available"]:
                return result["score"]
        except Exception:
            pass
        return self.score(feature_vector)

    def score(self, feature_vector: dict[str, float]) -> float:
        """
        Score a feature vector.
        Returns anomaly score 0-1 (higher = more anomalous).
        Returns 0.0 if model not trained yet.
        """
        if self.model is None:
            return 0.0

        vec = np.array(
            [[feature_vector.get(f, 0.0) for f in BEHAVIORAL_FEATURES]],
            dtype=np.float32
        )

        # sklearn returns negative scores: -1 = outlier, +1 = normal
        raw = self.model.score_samples(vec)[0]

        # Normalize to 0-1: more negative = more anomalous = higher score
        score = 1.0 - (raw + 0.5)
        return float(max(0.0, min(1.0, score)))

    def train_async(self):
        """Fit in a background thread so the event loop never waits for training; at most one fit at a time."""
        with self._train_lock:
            if self._training or len(self.training_data) < self.min_samples:
                return
            self._training = True

        def _run():
            try:
                self.train()
            except Exception as e:
                log.warning("Isolation Forest training failed: %s", e)
            finally:
                with self._train_lock:
                    self._training = False

        threading.Thread(target=_run, name="iforest-train", daemon=True).start()

    def _single_thread(self):
        """A model saved with n_jobs=-1 starts a thread pool for every single-vector score: run it sequentially."""
        try:
            if self.model is not None:
                self.model.n_jobs = 1
        except Exception:
            pass

    def _save(self):
        import pickle
        os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
        tmp = MODEL_PATH + ".tmp"
        with open(tmp, "wb") as f:
            pickle.dump(self.model, f)
        os.replace(tmp, MODEL_PATH)
        try:
            from . import model_integrity
            model_integrity.sign(MODEL_PATH)          # DET-10: the next load refuses a file this process did not write
        except Exception as e:
            log.error("model integrity tag not written (%s): the model will not be reloaded after a restart", e)

    def _load(self):
        if not os.path.exists(MODEL_PATH):
            return
        try:
            import pickle
            from . import model_integrity
            if not model_integrity.allowed_to_load(MODEL_PATH):
                return
            with open(MODEL_PATH, "rb") as f:
                self.model = pickle.load(f)
                self._single_thread()
            log.info("Isolation Forest model loaded from disk")
        except Exception as e:
            log.warning(f"Cannot load model: {e}")
