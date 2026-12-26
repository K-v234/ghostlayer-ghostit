"""GIE-07: shadow evaluation. A candidate scores the SAME windows as the active scorer with no alert authority and no access to GCRF or any action path
(this module imports nothing from gcrf/, control/ or the engine; a test checks that). It records comparable scores, which features were observed, the
model and schema ids, latency and availability. A candidate that fails or returns nothing is recorded as UNAVAILABLE: that is never a score of 0 and never
a negative vote. It never raises into the caller."""
from __future__ import annotations

import json
import math
import os
import time


class ShadowRunner:
    def __init__(self, candidate, active, log_path, *, model_id, schema_id, enabled=True, flag_threshold_candidate=None, flag_threshold_active=None):
        self.candidate, self.active, self.log_path = candidate, active, log_path
        self.model_id, self.schema_id, self.enabled = model_id, schema_id, enabled
        self.tc, self.ta = flag_threshold_candidate, flag_threshold_active
        os.makedirs(os.path.dirname(os.path.abspath(log_path)), exist_ok=True)

    def disable(self):
        """Kill switch for the shadow run only: stops candidate scoring; the active scorer is untouched."""
        self.enabled = False

    def observe(self, values, observed, ts=None, window_id=""):
        """Returns the ACTIVE scorer's result unchanged (or None): the shadow can never alter what the caller does."""
        a = None
        if self.active is not None:
            try:
                a = float(self.active(values, observed))
            except Exception:
                a = None
        if not self.enabled:
            return a
        rec = {"t": ts if ts is not None else time.time(), "window": window_id, "model": self.model_id, "schema": self.schema_id,
               "observed": int(sum(1 for o in observed if o)), "features": len(observed), "active": a, "candidate": None, "status": "unavailable", "latency_ms": None}
        try:
            t0 = time.perf_counter()
            c = self.candidate(values, observed)
            dt = (time.perf_counter() - t0) * 1000.0
            if c is None or not isinstance(c, (int, float)) or isinstance(c, bool) or not math.isfinite(float(c)):
                rec["status"] = "unavailable"                 # no output / a bad number: NOT a score
            else:
                rec.update(candidate=float(c), status="ok", latency_ms=round(dt, 4))
        except Exception as ex:
            rec["error"] = type(ex).__name__
        try:
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, sort_keys=True) + "\n")
        except OSError:
            pass
        return a


def summarize(log_path, thr_candidate=None, thr_active=None):
    rows = []
    with open(log_path, encoding="utf-8") as fh:
        for line in fh:
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
    n = len(rows)
    ok = [r for r in rows if r["status"] == "ok"]
    both = [r for r in ok if r["active"] is not None]
    rep = {"windows": n, "candidate_ok": len(ok), "candidate_unavailable": n - len(ok), "availability": None if n == 0 else round(len(ok) / n, 4),
           "models": sorted({r["model"] for r in rows}), "schemas": sorted({r["schema"] for r in rows}),
           "mean_observed_fraction": None if n == 0 else round(sum(r["observed"] / max(r["features"], 1) for r in rows) / n, 4)}
    if ok:
        lat = sorted(r["latency_ms"] for r in ok)
        q = lambda p: lat[min(len(lat) - 1, int(p * len(lat)))]
        rep["latency_ms"] = {"p50": q(0.5), "p95": q(0.95), "p99": q(0.99)}
    if len(both) >= 2:
        import statistics
        a = [r["active"] for r in both]; c = [r["candidate"] for r in both]
        try:
            rep["score_correlation"] = round(statistics.correlation(a, c), 4)
        except statistics.StatisticsError:
            rep["score_correlation"] = None
        if thr_candidate is not None and thr_active is not None:
            fa = [x > thr_active for x in a]; fc = [x > thr_candidate for x in c]
            rep["alerts_active"], rep["alerts_candidate"] = sum(fa), sum(fc)
            rep["disagreements"] = sum(1 for x, y in zip(fa, fc) if x != y)
            rep["disagreement_rate"] = round(rep["disagreements"] / len(both), 4)
            rep["only_candidate"], rep["only_active"] = sum(1 for x, y in zip(fa, fc) if y and not x), sum(1 for x, y in zip(fa, fc) if x and not y)
    return rep


REQUIRED_POLICY = ("min_shadow_windows", "min_availability", "max_p99_ms", "max_alert_ratio_vs_active", "min_recall_delta_vs_baseline",
                   "max_fp_per_endpoint_day_ratio", "require_claims_allowed", "required_schema_id")


def evaluate_gate(shadow, bench_candidate, bench_baseline, policy, claims_allowed):
    """Promotion gate against a VERSIONED release policy supplied by the owner. There are no built-in numeric thresholds: a missing key BLOCKS.
    bench_* are the holdout (or test) result dicts from bench.evaluate for the candidate and the current baseline."""
    missing = [k for k in REQUIRED_POLICY if k not in policy]
    if missing:
        return {"pass": False, "blocked": True, "reasons": ["release policy is missing: " + ", ".join(missing)]}
    why = []
    if shadow.get("windows", 0) < policy["min_shadow_windows"]:
        why.append("only %s shadow windows (policy %s)" % (shadow.get("windows", 0), policy["min_shadow_windows"]))
    if shadow.get("availability") is None or shadow["availability"] < policy["min_availability"]:
        why.append("candidate availability %s below %s" % (shadow.get("availability"), policy["min_availability"]))
    if policy["required_schema_id"] not in shadow.get("schemas", []) or len(shadow.get("schemas", [])) != 1:
        why.append("shadow ran with schemas %s, policy needs %s only" % (shadow.get("schemas"), policy["required_schema_id"]))
    p99 = (shadow.get("latency_ms") or {}).get("p99")
    if p99 is None or p99 > policy["max_p99_ms"]:
        why.append("p99 latency %s over %s" % (p99, policy["max_p99_ms"]))
    if shadow.get("alerts_active") and shadow.get("alerts_candidate") is not None and shadow["alerts_candidate"] > policy["max_alert_ratio_vs_active"] * shadow["alerts_active"]:
        why.append("candidate raises %s alerts vs %s for the active model" % (shadow["alerts_candidate"], shadow["alerts_active"]))
    if policy["require_claims_allowed"] and not claims_allowed:
        why.append("evaluation labels are not trusted observed data (claims_allowed false)")
    rc, rb = (bench_candidate or {}).get("recall"), (bench_baseline or {}).get("recall")
    if rc is None or rb is None:
        why.append("no recall for candidate or baseline")
    elif rc - rb < policy["min_recall_delta_vs_baseline"]:
        why.append("recall %s vs baseline %s regresses past the policy" % (rc, rb))
    fc, fb = (bench_candidate or {}).get("false_positives_per_endpoint_day"), (bench_baseline or {}).get("false_positives_per_endpoint_day")
    if fc is None or fb is None:
        why.append("no false-positive rate for candidate or baseline")
    elif fb > 0 and fc / fb > policy["max_fp_per_endpoint_day_ratio"]:
        why.append("false positives per endpoint-day %s vs %s exceed the policy ratio" % (fc, fb))
    elif fb == 0 and fc > 0 and policy["max_fp_per_endpoint_day_ratio"] <= 1:
        why.append("candidate has false positives where the baseline has none")
    return {"pass": not why, "blocked": False, "reasons": why}
