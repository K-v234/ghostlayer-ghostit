"""Join reviewed verdicts to the feature windows that caused the alerts (the missing wire of the learning loop). Offline, read-only, trains and signs nothing.

Inputs:  accepted verdicts (feedback.reviewed_labels), the review log written by detection/behavioral/review_log.py (GHOST_REVIEW_LOG), and the alerts
         behind each incident ({incident_id, comm, ts}; comm is "behavioral-ai:<entity>" for the behavioural engine, ts the alert time).
Output:  {incident_id: [FeatureRecord]} for feedback.to_dataset_rows, and a report.
Rules:   a window is matched only when the tenant AND the entity agree and the alert time is within `tolerance_s` of the window time; a window is used for one
         incident only; an alert with no logged window contributes nothing (missing is not zero, no feature value is ever invented); a window that did not
         alert is never matched (the verdict is about an alert); a window with no tenant is never matched (no guessing across tenants)."""
from __future__ import annotations

import datetime
import json
import os
import sys

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from model_pipeline.gie import dataset as _D
FR = _D.FR                    # the same strict importer the dataset builder uses (loaded by path; the detection package is not imported)

PREFIX = "behavioral-ai:"


def _epoch(x):
    if isinstance(x, datetime.datetime):
        return x.timestamp()
    if isinstance(x, str):
        return datetime.datetime.fromisoformat(x.replace("Z", "+00:00")).timestamp()
    x = float(x)
    return x / 1e9 if x > 1e17 else x / 1e3 if x > 1e11 else x          # ns, ms or s


def load_windows(path):
    """-> (windows, stats). Each window: {"rec": FeatureRecord, "alerted", "score", "window_key"}. Lines that are not valid versioned records are counted, not guessed."""
    out, st = [], {"read": 0, "bad": 0, "not_review_line": 0}
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            st["read"] += 1
            try:
                d = json.loads(line)
                if "alerted" not in d:
                    st["not_review_line"] += 1
                    continue
                out.append({"rec": FR.import_record(d), "alerted": bool(d["alerted"]), "score": float(d.get("score", 0.0)), "window_key": str(d.get("window_key", ""))})
            except (ValueError, FR.Rejected):
                st["bad"] += 1
    return out, st


def alert_targets(alerts):
    """-> ({incident_id: [(entity, epoch)]}, number of alerts that are not behavioural-engine alerts)."""
    tg, other = {}, 0
    for a in alerts:
        comm = str(a.get("comm") or "")
        if not comm.startswith(PREFIX) or not a.get("incident_id"):
            other += 1
            continue
        tg.setdefault(a["incident_id"], []).append((comm[len(PREFIX):], _epoch(a["ts"])))
    return tg, other


def records_by_incident(accepted, windows, alerts, tolerance_s=5.0):
    tg, other = alert_targets(alerts)
    rep = {"verdicts": len(accepted), "alerts_not_behavioural": other, "matched_windows": 0, "alerts_without_window": 0, "window_without_tenant": 0,
           "several_candidates": 0, "incidents_with_data": 0, "incidents_without_data": 0}
    used, out = set(), {}
    for v in accepted:
        got = []
        for entity, t in tg.get(v["incident_id"], []):
            cand = []
            for i, w in enumerate(windows):
                r = w["rec"]
                if i in used or not w["alerted"] or r.entity != entity or abs(r.ts - t) > tolerance_s:
                    continue
                if not r.tenant_id:
                    rep["window_without_tenant"] += 1
                    continue
                if r.tenant_id != v["tenant_id"]:
                    continue
                cand.append((abs(r.ts - t), i))
            if not cand:
                rep["alerts_without_window"] += 1
                continue
            if len(cand) > 1:
                rep["several_candidates"] += 1
            _, i = min(cand)
            used.add(i)
            got.append(windows[i]["rec"])
            rep["matched_windows"] += 1
        if got:
            out[v["incident_id"]] = got
            rep["incidents_with_data"] += 1
        else:
            rep["incidents_without_data"] += 1
    return out, rep
