"""M4.2 runner. Offline and read-only: reads two existing research caches per platform (baseline and evaluation), writes ONE new JSON and ONE new text file.

  python3 -m model_pipeline.gie.m42.run_m42 --host H --base-cache BASE.cache.jsonl --eval-cache EVAL.cache.jsonl --model data/models/isolation_forest.onnx --out PREFIX \
      [--expect SCORE_DIGESTS.json] [--sensitivity]
  python3 -m model_pipeline.gie.m42.run_m42 --compare A.json B.json

Exit codes: 0 ok; 2 an output file already exists (never overwritten); 3 a frozen file changed; 4 compare says NOT reproducible; 5 a score digest differs from the expected
(published) one; 6 an input was refused (cache problem, host mismatch, platforms mixed). Windows and Linux are separate runs and are never pooled.
Constants are pre-registered in vocab.py and are not command-line options."""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import subprocess
import sys

from .. import research_cache as RC
from .. import research_eval as RE
from . import featurestudy as FS
from . import frozen as FZ
from . import fusion as FU
from . import pairs as P
from . import scorers as SC
from . import vocab as V

LIMITS = [
    "offline replay of existing dev caches; one machine per platform; platforms are never pooled; not a test result and not a detection claim",
    "windows of one run or benign period are correlated: every interval resamples whole blocks, and few blocks mean wide intervals and INCONCLUSIVE labels (expected, not forced)",
    "a percentile bootstrap over few blocks can under-cover: a noise scorer can occasionally clear the eligibility bound by chance (about 4 of 40 synthetic noise scorers in testing), so eligibility is a screen, not proof of signal",
    "independence of two scorers does not make either detect attacks; a scorer must first pass eligibility (run-bootstrap AUROC lower bound above 0.5)",
    "seeded scorers enter the pair study with ONE pre-registered seed; other seeds appear only in the seed-sensitivity table when requested",
    "dev benign windows are back-to-back heavy workloads, so incidents per day overstate a real day; a combination that passes the gate is a reason for further study, not a promotion",
    "flow and novelty scorers are excluded (owner decision D-4); no score is reconstructed",
]


def file_info(path):
    if not path or not os.path.exists(path):
        return {"file": os.path.basename(path or ""), "sha256": None, "bytes": None}
    return {"file": os.path.basename(path), "sha256": RC.file_sha256(path), "bytes": os.path.getsize(path)}


def git_sha(root=None):
    try:
        out = subprocess.run(["git", "--no-optional-locks", "-C", root or FZ.ROOT, "rev-parse", "HEAD"], capture_output=True, text=True, timeout=30)
        return out.stdout.strip() if out.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def git_clean(root=None):
    """True only if git reports no modified, staged or untracked files. Read-only. Any error counts as NOT clean."""
    try:
        out = subprocess.run(["git", "--no-optional-locks", "-C", root or FZ.ROOT, "status", "--porcelain"], capture_output=True, text=True, timeout=60)
        return out.returncode == 0 and out.stdout.strip() == ""
    except (OSError, subprocess.SubprocessError):
        return False


def canon(x):
    if isinstance(x, float):
        return None if math.isnan(x) or math.isinf(x) else round(x, 9)
    if isinstance(x, dict):
        return {str(k): canon(v) for k, v in sorted(x.items(), key=lambda kv: str(kv[0]))}
    if isinstance(x, (list, tuple)):
        return [canon(v) for v in x]
    if hasattr(x, "item"):
        return canon(x.item())
    return x


def result_digest(core):
    return hashlib.sha256(json.dumps(canon(core), sort_keys=True).encode()).hexdigest()[:16]


class Refused(Exception):
    pass


def study(bh, bw, eh, ew, model, factories=None, expect=None, B=V.RESAMPLES, sensitivity_factories=None):
    """-> result dict (no I/O). bh/eh: cache headers, bw/ew: windows. factories: list of (label, constructor)."""
    try:
        RE._check_pair(bh, eh)
    except RC.CacheError as e:
        raise Refused(str(e))
    factories = SC.default_factories(model) if factories is None else factories
    scores, not_run, digests = {}, [], {}
    data = None
    for label, make in factories:
        try:
            cand = make()
            s, fit, cal = SC.run_protocol(cand, bw, ew)
        except Exception as e:  # a scorer that cannot run is reported, never replaced by invented scores
            not_run.append({"name": label, "reason": "%s: %s" % (type(e).__name__, e)})
            continue
        scores[label] = s
        digests[label] = s["digest"]
        if data is None:
            data = P.Data(ew, cal, fit)
    names = list(scores)
    res = {"schema": V.SCHEMA, "study_version": V.STUDY_VERSION, "host": bh["host"], "platform": bh["platform"],
           "windows": {"eval": len(ew), "eval_benign": sum(1 for w in ew if w["label"] == "benign"), "eval_attack": sum(1 for w in ew if w["label"] == "malicious"),
                       "baseline": len(bw)},
           "constants": {k: getattr(V, k) for k in ("SEED", "RESAMPLES", "BUDGETS", "SPLIT", "RHO_DEPENDENT", "RHO_INDEPENDENT", "RATIO_DEPENDENT", "RATIO_INDEPENDENT_UPPER", "MIN_EXPECTED",
                                                       "MAX_UNDEFINED_SHARE", "MIN_GAIN", "SUSPICIOUS_AUROC", "PAGE_BUDGET", "QUEUE_BUDGET", "AUROC_ELIGIBLE_LOWER", "FOREST_SEED", "SNN_SEED")},
           "definitions": V.DEFINITIONS, "scorer_digests": digests, "scorers": {n: {"describe": scores[n]["describe"]} for n in names}, "not_run": not_run, "excluded": SC.EXCLUDED, "limits": LIMITS}
    res["constants"]["BUDGETS"] = list(V.BUDGETS)
    exp = {"provided": expect is not None, "mismatch": [], "checked": []}
    if expect is not None:
        for n, want in expect.items():
            if n in digests:
                exp["checked"].append(n)
                if digests[n] != want:
                    exp["mismatch"].append({"scorer": n, "expected": want, "got": digests[n]})
            else:
                exp["mismatch"].append({"scorer": n, "expected": want, "got": None})
    res["expect"] = exp
    if data is None:
        res.update({"eligibility": {}, "duplicates": {}, "eligible": [], "pairs": [], "combination": [], "strongest_single": None})
    else:
        ev = {n: scores[n]["ev"] for n in names}
        cal = {n: scores[n]["cal"] for n in names}
        elig = P.eligibility(ev, data, B)
        dup = P.duplicates(ev, names)
        eligible = [n for n in names if elig[n]["eligible"] and n not in dup]
        res["eligibility"], res["duplicates"], res["eligible"] = elig, dup, eligible
        res["eligibility_all_pairs_note"] = "pairs are computed only among eligible, non-duplicate scorers; the number of pairs tested is %d" % (len(eligible) * (len(eligible) - 1) // 2)
        res["pairs"] = P.all_pairs(eligible, data, cal, ev, B)
        strongest = max(eligible, key=lambda n: elig[n]["auroc"]) if eligible else None
        res["strongest_single"] = strongest
        combos = []
        for p in res["pairs"]:
            if p["label"] == V.INDEPENDENT and strongest:
                combos.append(FU.gate(strongest, p["a"], p["b"], data, cal, ev, B=B))
        res["combination"] = combos
        res["combination_outcome"] = ("no combination supported: no eligible INDEPENDENT pair" if not combos else
                                     ("gate passed for: %s" % [c["pair"] for c in combos if c["passes"]] if any(c["passes"] for c in combos) else "no combination supported: the gate failed for every independent pair"))
    res["features"] = FS.study(ew, bh["v1_names"], B)
    if sensitivity_factories:
        sens = {}
        for label, make in sensitivity_factories:
            try:
                cand = make()
                s, _f, _c = SC.run_protocol(cand, bw, ew)
                sens[label] = P.eligibility({label: s["ev"]}, data, B)[label] if data is not None else None
                sens[label]["digest"] = s["digest"]
            except Exception as e:
                sens[label] = {"not_run": "%s: %s" % (type(e).__name__, e)}
        res["seed_sensitivity"] = sens
    return res


def evidence(base_cache, eval_cache, host):
    return {"base_cache": file_info(base_cache), "eval_cache": file_info(eval_cache), "host_selector": host}


def render(res):
    L = ["== M4.2 independence and combination study | host %s | platform %s | schema %s | digest %s" % (res["host"], res["platform"], res["schema"], res["digest"]),
         "inputs: base cache %s (sha256 %s), eval cache %s (sha256 %s)" % (res["input"]["base_cache"]["file"], (res["input"]["base_cache"]["sha256"] or "")[:16],
                                                                           res["input"]["eval_cache"]["file"], (res["input"]["eval_cache"]["sha256"] or "")[:16]),
         "code %s, clean working tree: %s | frozen files checked %d, changed %s" % ((res["code_sha"] or "?")[:12], res["clean_worktree"], len(FZ.FROZEN), res["frozen_changed"]),
         "windows: %s" % res["windows"], ""]
    L.append("SCORER DIGESTS (compare with the recorded E0b/E1/E2/E3 runs): %s" % json.dumps(res["scorer_digests"], sort_keys=True))
    L.append("expected-digest check: %s" % ("NOT CHECKED (no --expect file)" if not res["expect"]["provided"] else ("MISMATCH %s" % res["expect"]["mismatch"] if res["expect"]["mismatch"] else "all %d match" % len(res["expect"]["checked"]))))
    for n in res["not_run"]:
        L.append("NOT RUN: %s (%s)" % (n["name"], n["reason"]))
    for n in res["excluded"]:
        L.append("EXCLUDED: %s (%s)" % (n["name"], n["reason"]))
    L += ["", "ELIGIBILITY (run-bootstrap AUROC, lower bound must exceed %.1f; window level, optimistic):" % V.AUROC_ELIGIBLE_LOWER]
    for n, e in res.get("eligibility", {}).items():
        L.append("  %-28s AUROC %s CI %s  %s%s" % (n, None if e["auroc"] is None else round(e["auroc"], 3), None if not e["ci95"] else [round(x, 3) for x in e["ci95"]],
                                                   "ELIGIBLE" if e["eligible"] else "not eligible (%s)" % e["reason"], "  DUPLICATE of %s" % res["duplicates"][n]["of"] if n in res["duplicates"] else ""))
    L += ["eligible scorers used for pairs: %s" % res.get("eligible"), res.get("eligibility_all_pairs_note", ""), "", "PAIRS (benign windows; labels use pre-registered rules):"]
    if not res.get("pairs"):
        L.append("  none: fewer than two eligible scorers")
    for p in res.get("pairs", []):
        r = p["rho"]
        L.append("  %s x %s: %s | |rho| %s CI %s (%s)" % (p["a"], p["b"], p["label"], None if r["abs_rho"] is None else round(r["abs_rho"], 3), None if not r["ci"] else [round(x, 3) for x in r["ci"]], r["status"]))
        for n, c in p["co_alert"].items():
            L.append("      budget %s/day: %s | co-alert %d, expected %.2f, ratio %s CI %s (%s)" % (n, c["label"], c["observed"], c["expected"], None if c["ratio"] is None else round(c["ratio"], 2),
                                                                                           None if not c["ci"] else [round(x, 2) for x in c["ci"]], c["status"]))
    L += ["", "COMBINATION: %s" % res.get("combination_outcome", "n/a")]
    for c in res.get("combination", []):
        L.append("  pair %s vs single %s: gain %s CI %s; criteria %s; passes %s" % (c["pair"], c["single"], None if c["auroc_diff"]["point"] is None else round(c["auroc_diff"]["point"], 4),
                                                                                     c["auroc_diff"]["ci"], c["criteria"], c["passes"]))
    f = res["features"]
    L += ["", "FEATURES (descriptive): benign entity-windows %d, attack %d; exact multiples %s" % (f["benign"]["entity_windows"], f["attack"]["entity_windows"], f["exact_multiples"]),
          "  benign pairs flagged dependent %d of %d; attack %d of %d; constant features benign %s" % (len(f["benign"]["pairs_flagged_dependent"]), f["benign"]["pairs_tested"],
                                                                                                     len(f["attack"]["pairs_flagged_dependent"]), f["attack"]["pairs_tested"], f["benign"]["constant_features"])]
    L += ["", "LIMITS (always printed):"] + ["  - " + x for x in res["limits"]]
    L.append("NOTE: labels describe statistical dependence between scores. They are not detection results.")
    return "\n".join(L)


def build(base_cache, eval_cache, host, model, expect=None, factories=None, B=V.RESAMPLES, sensitivity=False, sens_factories=None):
    bh, bw = RC.load(base_cache)
    eh, ew = RC.load(eval_cache)
    if bh["host"] != host or eh["host"] != host:
        raise Refused("host selector %r does not match the caches (%r, %r)" % (host, bh["host"], eh["host"]))
    if sensitivity and sens_factories is None:
        sens_factories = SC.sensitivity_factories()
    res = study(bh, bw, eh, ew, model, factories, expect, B, sens_factories if sensitivity else None)
    res["input"] = evidence(base_cache, eval_cache, host)
    res["input"]["events_sha256"] = {"baseline": bh["events"]["sha256"], "evaluation": eh["events"]["sha256"]}
    res["host"] = bh["host"]
    res["code_sha"] = git_sha()
    res["clean_worktree"] = git_clean()
    res["frozen_changed"] = FZ.check()
    core = {k: res.get(k) for k in ("scorer_digests", "eligibility", "duplicates", "eligible", "pairs", "combination", "features", "strongest_single")}
    res["digest"] = result_digest(core)
    return res


def compare(a, b):
    same_in = (a["input"]["base_cache"].get("sha256") is not None and a["input"]["base_cache"].get("sha256") == b["input"]["base_cache"].get("sha256")
               and a["input"]["eval_cache"].get("sha256") is not None and a["input"]["eval_cache"].get("sha256") == b["input"]["eval_cache"].get("sha256"))
    same_digest = a.get("digest") == b.get("digest")
    same_scorers = a.get("scorer_digests") == b.get("scorer_digests")
    same_const = a.get("constants") == b.get("constants")
    same_code = isinstance(a.get("code_sha"), str) and bool(a.get("code_sha")) and a.get("code_sha") == b.get("code_sha")
    same_ver = isinstance(a.get("study_version"), str) and bool(a.get("study_version")) and a.get("study_version") == b.get("study_version")
    clean = a.get("clean_worktree") is True and b.get("clean_worktree") is True
    same_host = isinstance(a.get("host"), str) and bool(a.get("host")) and a.get("host") == b.get("host")
    return {"same_input": same_in, "same_digest": same_digest, "same_scorer_digests": same_scorers, "same_constants": same_const, "same_code_sha": same_code,
            "same_study_version": same_ver, "both_worktrees_clean": clean, "same_host": same_host,
            "reproducible": same_in and same_digest and same_scorers and same_const and same_code and same_ver and clean and same_host}


def _write_new(path, text):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--host")
    ap.add_argument("--base-cache")
    ap.add_argument("--eval-cache")
    ap.add_argument("--model", default=RE.DEFAULT_MODEL)
    ap.add_argument("--out")
    ap.add_argument("--expect")
    ap.add_argument("--sensitivity", action="store_true")
    ap.add_argument("--compare", nargs=2)
    a = ap.parse_args(argv)
    if a.compare:
        ra, rb = (json.load(open(p, encoding="utf-8")) for p in a.compare)
        out = compare(ra, rb)
        print(json.dumps(out))
        return 0 if out["reproducible"] else 4
    if not (a.host and a.base_cache and a.eval_cache and a.out):
        ap.error("--host, --base-cache, --eval-cache and --out are required")
    jp, tp = a.out + ".json", a.out + ".txt"
    if os.path.exists(jp) or os.path.exists(tp):
        print("refusing to overwrite an existing output: %s / %s" % (jp, tp), file=sys.stderr)
        return 2
    if FZ.check():
        print("frozen files changed BEFORE the run: %s" % FZ.check(), file=sys.stderr)
        return 3
    expect = None
    if a.expect:
        with open(a.expect, encoding="utf-8") as fh:
            expect = json.load(fh)
    try:
        res = build(a.base_cache, a.eval_cache, a.host, a.model, expect, sensitivity=a.sensitivity)
    except (Refused, RC.CacheError) as e:
        print("refused: %s" % e, file=sys.stderr)
        return 6
    if res["frozen_changed"]:
        print("frozen files changed DURING the run: %s" % res["frozen_changed"], file=sys.stderr)
        return 3
    try:
        _write_new(jp, json.dumps(canon(res), indent=1, sort_keys=True))
        _write_new(tp, render(res))
    except FileExistsError:
        print("refusing to overwrite an existing output", file=sys.stderr)
        return 2
    print(render(res))
    return 5 if res["expect"]["mismatch"] else 0


if __name__ == "__main__":
    sys.exit(main())
