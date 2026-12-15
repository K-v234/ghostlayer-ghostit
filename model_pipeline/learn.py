"""
Ghost IT: controlled learning loop (item 8). Models learn from real telemetry, but only through steps a human can read and reverse.

  build     read the behavioural vector log (GHOST_FV_LOG), drop duplicates, bad rows and every window near a known incident,
            train a CANDIDATE Isolation Forest and test it against (1) a held-out slice of real data, (2) a fixed attack-probe
            set, (3) the incumbent model when given, (4) its own ONNX export. The candidate is written UNSIGNED with a report.
  shadow    a forward test: score vectors logged AFTER the candidate was built (never seen in training) and record the result.
  promote   a named human signs it: refused unless build and shadow gates passed and the files still match the report; signs with the
            production key (so it runs on the release machine only), with a monotonic model_version that verify_model enforces
            (anti-rollback), keeps the previous model, appends a promotion record.
  rollback  re-signs the previous model under a NEW higher version (a lower version is refused by design).
Nothing here changes a running model by itself: a promoted file is picked up by the existing signed-model reload path."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import shutil
import sys
import time

import numpy as np

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

MIN_SAMPLES = 500
MIN_SHADOW = 200
MAX_FLAG_RATE = 0.10
MIN_PROBE_DETECT = 0.8
MIN_ONNX_MATCH = 0.99
MAX_ABS = 1e12


def features():
    import importlib.util
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "detection", "behavioral", "features.py")
    spec = importlib.util.spec_from_file_location("ghost_behavioral_features", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return list(mod.BEHAVIORAL_FEATURES)


def _read_lines(path):
    for p in (path + ".1", path):          # the rotated file is older
        if os.path.exists(p):
            with open(p) as f:
                for line in f:
                    yield line


def load_vectors(path, n_features, windows=(), margin_s=3600.0, after_ts=None):
    """-> (rows ndarray, stats). A row is {"ts": epoch, "v": [n_features floats]}; rows without a timestamp are refused because they
    cannot be checked against incident windows."""
    st = {"read": 0, "bad": 0, "no_timestamp": 0, "duplicate": 0, "near_incident": 0, "before_cutoff": 0, "used": 0}
    seen, rows = set(), []
    for line in _read_lines(path):
        line = line.strip()
        if not line:
            continue
        st["read"] += 1
        try:
            rec = json.loads(line)
            v = [float(x) for x in rec["v"]]
            if len(v) != n_features or not all(math.isfinite(x) and abs(x) <= MAX_ABS for x in v):
                raise ValueError
        except Exception:
            st["bad"] += 1
            continue
        ts = rec.get("ts")
        if not isinstance(ts, (int, float)):
            st["no_timestamp"] += 1
            continue
        if after_ts is not None and ts <= after_ts:
            st["before_cutoff"] += 1
            continue
        if any(a - margin_s <= ts <= b + margin_s for a, b in windows):
            st["near_incident"] += 1
            continue
        key = (round(ts, 2), tuple(v))
        if key in seen:
            st["duplicate"] += 1
            continue
        seen.add(key)
        rows.append((ts, v))
    rows.sort()
    st["used"] = len(rows)
    return np.array([v for _, v in rows], dtype=np.float32).reshape(-1, n_features), st


def _is_heldout(row):
    return hashlib.sha256(np.asarray(row, dtype=np.float32).tobytes()).digest()[0] < 51      # ~20 %


def split(X):
    mask = np.array([_is_heldout(r) for r in X], dtype=bool)
    return X[~mask], X[mask]


BUILTIN_PROBES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "eval_probes.json")


def probes(names, path=None):
    with open(path or BUILTIN_PROBES) as f:
        ps = json.load(f)["probes"]
    return np.array([[float(p.get(n, 0.0)) for n in names] for p in ps], dtype=np.float32)


AGENT_PROBE_FACTOR = 2.0


def agent_probes(X, names, factor=AGENT_PROBE_FACTOR):
    """Probe set matched to what THIS agent records. Fixed rule, decided before any candidate was looked at: take the built-in probes,
    keep only the features that vary in the quiet data (max > 0), set each to `factor` x the largest value seen in quiet data, drop a
    probe left with fewer than 2 features. It tests that a model reacts to clearly out-of-range behaviour on features the agent
    really produces; it is not a measure of real attack recall."""
    with open(BUILTIN_PROBES) as f:
        base = json.load(f)["probes"]
    mx = {n: float(X[:, i].max()) for i, n in enumerate(names)} if len(X) else {}
    out, dropped = [], []
    for p in base:
        feats = {k: round(factor * mx[k], 6) for k in p if k != "name" and mx.get(k, 0.0) > 0.0}
        if len(feats) >= 2:
            out.append(dict(name=p["name"], **feats))
        else:
            dropped.append(p["name"])
    return {"note": "Derived from this agent's quiet data: only features that vary there, each at %gx the largest quiet value; probes left with fewer than 2 features dropped (%s). "
                    "A floor for 'reacts to extreme out-of-range behaviour', not a measure of real attack recall." % (factor, ", ".join(dropped) or "none"),
            "probes": out, "dropped": dropped}


def _train(X, contamination=0.05):
    from model_pipeline.train import train_isolation_forest
    return train_isolation_forest(X, contamination)


def _export(model, n_features, path):
    from skl2onnx import convert_sklearn
    from skl2onnx.common.data_types import FloatTensorType
    onx = convert_sklearn(model, initial_types=[("X", FloatTensorType([None, n_features]))], target_opset={"": 17, "ai.onnx.ml": 3})
    m = onx.metadata_props.add()
    m.key, m.value = "ghost_offset", repr(float(model.offset_))          # lets inference/runtime.py map back to score_samples
    with open(path, "wb") as f:
        f.write(onx.SerializeToString())


def _onnx_flags(path, X):
    import onnxruntime as ort
    s = ort.InferenceSession(path, providers=["CPUExecutionProvider"])
    out = s.run(None, {"X": np.asarray(X, dtype=np.float32)})
    return np.asarray(out[0]).reshape(-1) == -1


def _flags(model, X):
    return model.predict(X) == -1


def _sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def _dataset_sha(X):
    return hashlib.sha256(np.ascontiguousarray(X).tobytes()).hexdigest()


def build(fv_log, out_dir, windows=(), incumbent=None, margin_s=3600.0, min_samples=MIN_SAMPLES, now=None, probes_path=None, contamination=0.05):
    if not 0.0 < contamination <= 0.5:
        raise ValueError("contamination must be in (0, 0.5]")
    names = features()
    X, st = load_vectors(fv_log, len(names), windows, margin_s)
    now = now or time.time()
    train, held = split(X)
    rep = {"created_ts": now, "fv_log": os.path.abspath(fv_log), "feature_names": names, "data": st, "windows_excluded": len(windows),
           "margin_s": margin_s, "contamination": contamination, "n_train": int(len(train)), "n_heldout": int(len(held)), "dataset_sha256": _dataset_sha(X) if len(X) else "",
           "unique_fraction": round(st["used"] / max(1, st["used"] + st["duplicate"]), 4), "gates": {}, "metrics": {}}
    rep["gates"]["enough_real_samples"] = bool(len(train) >= min_samples)
    cand = os.path.join(out_dir, "cand-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(now)))
    os.makedirs(cand, exist_ok=True)
    if not rep["gates"]["enough_real_samples"] or len(held) < 20:
        rep["gates"]["enough_real_samples"] = False
        rep["passed"] = False
        rep["reason"] = "not enough real telemetry: %d training rows (need %d), %d held out" % (len(train), min_samples, len(held))
        _write(cand, rep)
        return cand, rep
    model = _train(train, contamination)
    P = probes(names, probes_path)
    rep["probes"] = {"file": probes_path or "built-in", "sha256": _sha(probes_path or BUILTIN_PROBES), "count": int(len(P))}
    onnx_path = os.path.join(cand, "candidate.onnx")
    _export(model, len(names), onnx_path)
    held_rate = float(_flags(model, held).mean())
    probe_rate = float(_flags(model, P).mean())
    sample = held[: min(len(held), 500)]
    match = float((_onnx_flags(onnx_path, sample) == _flags(model, sample)).mean())
    rep["metrics"] = {"heldout_flag_rate": round(held_rate, 4), "probe_detect_rate": round(probe_rate, 4), "onnx_match": round(match, 4)}
    g = rep["gates"]
    g["heldout_flag_rate_ok"] = held_rate <= MAX_FLAG_RATE
    g["probe_detect_ok"] = probe_rate >= MIN_PROBE_DETECT
    g["onnx_matches_sklearn"] = match >= MIN_ONNX_MATCH
    g["not_mostly_duplicates"] = rep["unique_fraction"] >= 0.5
    if incumbent:
        i_held = float(_onnx_flags(incumbent, held).mean())
        i_probe = float(_onnx_flags(incumbent, P).mean())
        rep["metrics"].update({"incumbent_heldout_flag_rate": round(i_held, 4), "incumbent_probe_detect_rate": round(i_probe, 4),
                               "incumbent_sha256": _sha(incumbent)})
        g["not_noisier_than_incumbent"] = held_rate <= i_held + 0.03
        g["detects_at_least_incumbent"] = probe_rate >= i_probe
    rep["candidate_sha256"] = _sha(onnx_path)
    rep["passed"] = all(g.values())
    _write(cand, rep)
    return cand, rep


def _write(cand, rep):
    with open(os.path.join(cand, "report.json"), "w") as f:
        json.dump(rep, f, indent=2, sort_keys=True)


def _load(cand, name):
    with open(os.path.join(cand, name)) as f:
        return json.load(f)


def shadow(cand, fv_log, windows=(), incumbent=None, min_rows=MIN_SHADOW, now=None):
    rep = _load(cand, "report.json")
    names = rep["feature_names"]
    X, st = load_vectors(fv_log, len(names), windows, rep["margin_s"], after_ts=rep["created_ts"])
    sh = {"checked_ts": now or time.time(), "candidate_sha256": rep.get("candidate_sha256"), "data": st, "n_rows": int(len(X)), "gates": {}, "metrics": {}}
    sh["gates"]["enough_new_rows"] = bool(len(X) >= min_rows)
    if len(X):
        path = os.path.join(cand, "candidate.onnx")
        rate = float(_onnx_flags(path, X).mean())
        sh["metrics"]["forward_flag_rate"] = round(rate, 4)
        sh["gates"]["forward_flag_rate_ok"] = rate <= MAX_FLAG_RATE
        if incumbent:
            i_rate = float(_onnx_flags(incumbent, X).mean())
            sh["metrics"]["incumbent_forward_flag_rate"] = round(i_rate, 4)
            sh["gates"]["not_noisier_than_incumbent"] = rate <= i_rate + 0.03
    sh["passed"] = bool(sh["gates"]) and all(sh["gates"].values())
    with open(os.path.join(cand, "shadow.json"), "w") as f:
        json.dump(sh, f, indent=2, sort_keys=True)
    return sh


class PromotionRefused(Exception):
    pass


def _highest(models_dir, name):
    best = 0
    p = os.path.join(models_dir, "promotions.jsonl")
    if os.path.exists(p):
        for line in open(p):
            try:
                r = json.loads(line)
                if r.get("model_name") == name:
                    best = max(best, int(r["model_version"]))
            except Exception:
                pass
    return best


def _sign_and_record(src, models_dir, name, by, record):
    from inference.signing import sign_model
    version = _highest(models_dir, name) + 1
    dst = os.path.join(models_dir, name + ".onnx")
    os.makedirs(models_dir, exist_ok=True)
    kept = None
    if os.path.exists(dst):
        kept = "%s.onnx.v%d" % (name, _highest(models_dir, name))
        shutil.copy2(dst, os.path.join(models_dir, kept))
        for ext in (".sig",):
            if os.path.exists(dst + ext):
                shutil.copy2(dst + ext, os.path.join(models_dir, kept + ext))
    shutil.copy2(src, dst)
    sign_model(dst, model_version=version)
    rec = dict(record, model_name=name, model_version=version, promoted_by=by, promoted_ts=time.time(), sha256=_sha(dst), previous=kept)
    with open(os.path.join(models_dir, "promotions.jsonl"), "a") as f:
        f.write(json.dumps(rec, sort_keys=True) + "\n")
    return rec


def promote(cand, by, name, models_dir):
    if not by or not by.strip():
        raise PromotionRefused("the name of the person promoting is required")
    rep, sh = _load(cand, "report.json"), None
    if not rep.get("passed"):
        raise PromotionRefused("the build gates did not pass: " + str(rep.get("reason") or [k for k, v in rep["gates"].items() if not v]))
    try:
        sh = _load(cand, "shadow.json")
    except OSError:
        raise PromotionRefused("no shadow test yet: run `learn.py shadow` on vectors logged after the build")
    if not sh.get("passed"):
        raise PromotionRefused("the shadow test did not pass: " + str([k for k, v in sh["gates"].items() if not v]))
    path = os.path.join(cand, "candidate.onnx")
    if _sha(path) != rep["candidate_sha256"] or sh.get("candidate_sha256") != rep["candidate_sha256"]:
        raise PromotionRefused("the candidate file does not match its report (changed after testing)")
    return _sign_and_record(path, models_dir, name, by, {"kind": "promote", "candidate": os.path.basename(os.path.abspath(cand)),
                                                          "dataset_sha256": rep["dataset_sha256"], "report_sha256": _sha(os.path.join(cand, "report.json"))})


def rollback(by, name, models_dir):
    if not by or not by.strip():
        raise PromotionRefused("the name of the person rolling back is required")
    cur = _highest(models_dir, name)
    prev = os.path.join(models_dir, "%s.onnx.v%d" % (name, cur - 1)) if cur >= 1 else None   # after the first promotion: the model that was in place before (v0)
    if not prev or not os.path.exists(prev):
        raise PromotionRefused("no previous model is kept")
    return _sign_and_record(prev, models_dir, name, by, {"kind": "rollback", "restored_from": os.path.basename(prev)})


def _windows(path):
    if not path:
        return []
    with open(path) as f:
        return [(float(a), float(b)) for a, b in json.load(f)]


def main(argv=None):
    ap = argparse.ArgumentParser(description="Ghost IT controlled learning loop")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build"); b.add_argument("--fv-log", required=True); b.add_argument("--out", required=True)
    b.add_argument("--incidents"); b.add_argument("--incumbent"); b.add_argument("--margin-s", type=float, default=3600.0); b.add_argument("--probes"); b.add_argument("--contamination", type=float, default=0.05)
    ap_ = sub.add_parser("agent-probes"); ap_.add_argument("--fv-log", required=True); ap_.add_argument("--out", required=True)
    ap_.add_argument("--incidents"); ap_.add_argument("--margin-s", type=float, default=3600.0)
    s = sub.add_parser("shadow"); s.add_argument("cand"); s.add_argument("--fv-log", required=True); s.add_argument("--incidents"); s.add_argument("--incumbent")
    p = sub.add_parser("promote"); p.add_argument("cand"); p.add_argument("--by", required=True); p.add_argument("--model-name", required=True); p.add_argument("--models-dir", required=True)
    r = sub.add_parser("rollback"); r.add_argument("--by", required=True); r.add_argument("--model-name", required=True); r.add_argument("--models-dir", required=True)
    a = ap.parse_args(argv)
    try:
        if a.cmd == "agent-probes":
            names = features()
            X, st = load_vectors(a.fv_log, len(names), _windows(a.incidents), a.margin_s)
            doc = agent_probes(X, names)
            with open(a.out, "w") as f:
                json.dump(doc, f, indent=1)
            print("agent probes: %d kept, %d dropped (%s) from %d quiet rows -> %s" % (len(doc["probes"]), len(doc["dropped"]), ", ".join(doc["dropped"]) or "none", st["used"], a.out))
            return 0 if doc["probes"] else 1
        if a.cmd == "build":
            c, rep = build(a.fv_log, a.out, _windows(a.incidents), a.incumbent, a.margin_s, probes_path=a.probes, contamination=a.contamination)
            print(c, "PASSED" if rep["passed"] else "FAILED", json.dumps({"data": rep["data"], "metrics": rep["metrics"], "gates": rep["gates"]}))
            return 0 if rep["passed"] else 1
        if a.cmd == "shadow":
            sh = shadow(a.cand, a.fv_log, _windows(a.incidents), a.incumbent)
            print("PASSED" if sh["passed"] else "FAILED", json.dumps({"rows": sh["n_rows"], "metrics": sh["metrics"], "gates": sh["gates"]}))
            return 0 if sh["passed"] else 1
        rec = promote(a.cand, a.by, a.model_name, a.models_dir) if a.cmd == "promote" else rollback(a.by, a.model_name, a.models_dir)
        print("model %s version %d signed (%s) by %s" % (rec["model_name"], rec["model_version"], rec["kind"], rec["promoted_by"]))
        return 0
    except PromotionRefused as e:
        print("refused:", e)
        return 2


if __name__ == "__main__":
    sys.exit(main())
