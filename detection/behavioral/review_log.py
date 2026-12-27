"""Review log: every behavioural window the engine flushed, WITH its identity and whether it alerted. Opt-in (GHOST_REVIEW_LOG=<file>), bounded, never raises.

Why it exists (learning-loop gap, 27 Dec): the feature log (GHOST_FV_LOG) is written only for windows that did NOT alert (AI-04) and carries no tenant,
machine or entity. So a human verdict on an incident ("false positive", "true positive") could never be tied to the feature window that caused it,
and the reviewed-label code (model_pipeline/gie/feedback.py) had nothing to build a dataset from. This file keeps the windows a person actually reviews.

It does NOT feed training, scoring, the baseline or the forest: AI-04 is unchanged (an alerted window is still never learned from automatically).
Only a reviewed verdict, through model_pipeline/gie/review_join.py and the feedback rules, can turn one of these windows into a label.
Each line is a normal versioned feature record (feature_record.import_record reads it) plus "alerted", "score" and "window_key"."""
import hashlib
import json
import os
import time

try:
    from .feature_record import writer_record
except ImportError:                      # imported as a top-level module (tests, scripts)
    from feature_record import writer_record


def window_key(entity, ts, values) -> str:
    h = hashlib.sha256(("%s|%.2f|%s" % (entity, ts, ",".join("%.6g" % x for x in values))).encode()).hexdigest()
    return h[:16]


def log_window(entity_id, fv, score, alerted, tenant="", machine="", ts=None):
    path = os.environ.get("GHOST_REVIEW_LOG")
    if not path:
        return
    try:
        ts = time.time() if ts is None else ts
        cap = int(float(os.environ.get("GHOST_REVIEW_LOG_MAX_MB", "50")) * 1048576)
        try:
            if os.path.getsize(path) > cap:
                os.replace(path, path + ".1")
        except OSError:
            pass
        rec = writer_record(fv, ts, "observed", tenant_id=tenant, machine_id=machine, entity=entity_id)
        rec["alerted"] = bool(alerted)
        rec["score"] = round(float(score), 4)
        rec["window_key"] = window_key(entity_id, rec["ts"], rec["v"])
        with open(path, "a") as fh:
            fh.write(json.dumps(rec) + "\n")
    except Exception:
        pass
