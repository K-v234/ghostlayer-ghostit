"""M4.2 runner. Offline and read-only: reads two existing research caches per platform (baseline and evaluation), writes ONE new JSON and ONE new text file.

  python3 -m model_pipeline.gie.m42.run_m42 --host H --base-cache BASE.cache.jsonl --eval-cache EVAL.cache.jsonl --model data/models/isolation_forest.onnx --out PREFIX \
      [--expect EXPECTED_DIGESTS.json  (made by expected_digests.py from the recorded reports)]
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
from . import expected_digests as ED
from . import vocab as V

LIMITS = [
    "offline replay of existing dev caches; one machine per platform; platforms are never pooled; not a test result and not a detection claim",
    "windows of one run or benign period are correlated: every interval resamples whole blocks, and few blocks mean wide intervals and INCONCLUSIVE labels (expected, not forced)",
    "a percentile bootstrap over few blocks can under-cover: a noise scorer can occasionally clear the eligibility bound by chance (about 4 of 40 synthetic noise scorers in testing), so eligibility is a screen, not proof of signal",
    "independence of two scorers does not make either detect attacks; a scorer must first pass eligibility (run-bootstrap AUROC lower bound above 0.5)",
    "seeded scorers are evaluated with ALL recorded seeds (forest 42,1,2,3,4; SNN 7..41); they enter pairs as the all-seed mean (an ensemble, a different scorer from any one seed) and each seed is substituted into every INDEPENDENT pair as a stability check; 'SNN control' is read as the E3 SNN, its memory ablations are not entered",
    "dev benign windows are back-to-back heavy workloads, so incidents per day overstate a real day; a combination that passes the gate is a reason for further study, not a promotion",
    "flow and novelty scorers are excluded (owner decision D-4); no score is reconstructed",
    "amendment M4.2-A1 (saturation) is a POST-HOC methodological amendment adopted after the first Linux replay of m42.study.v1; it was not pre-registered; the original labels are reported beside the amended ones as label_original",
    "amendment M4.2-A2 (ratio power) is a further POST-HOC methodological amendment, not pre-registered: a row whose largest attainable ratio n/max(alerts) is below 2 (either scorer flags more than half of the benign windows) carries no co-alert evidence of independence and is UNINFORMATIVE; v1, A1 and A2 labels are reported separately (label_original, label_a1, label)",
    "a pair that is DEPENDENT by |rho| stays DEPENDENT whatever its co-alert rows show: its rows may all be UNINFORMATIVE (no co-alert evidence) while the pair label rests on the |rho| lower bound",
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


def _run_all(factories, seed_families, bw, ew):
    """-> scores (plain scorers and seed ensembles), members (family -> {member label: result}), digests (plain + members), ensemble digests, not_run, data."""
    scores, members, digests, ens_digests, not_run, data = {}, {}, {}, {}, [], None
    for label, make in factories:
        try:
            s, fit, cal = SC.run_protocol(make(), bw, ew)
        except Exception as e:  # a scorer that cannot run is reported, never replaced by invented scores
            not_run.append({"name": label, "reason": "%s: %s" % (type(e).__name__, e)})
            continue
        scores[label] = s
        digests[label] = s["digest"]
        data = data or P.Data(ew, cal, fit)
    for family, seeds in seed_families:
        got, failed = {}, []
        for seed, label, make in seeds:
            try:
                s, fit, cal = SC.run_protocol(make(), bw, ew)
            except Exception as e:
                failed.append({"name": label, "seed": seed, "reason": "%s: %s" % (type(e).__name__, e)})
                continue
            got[label] = dict(s, seed=seed)
            digests[label] = s["digest"]
            data = data or P.Data(ew, cal, fit)
        not_run += failed
        members[family] = got
        if failed:          # an ensemble over fewer seeds than the protocol would be a silent narrowing: it is not built
            not_run.append({"name": SC.ensemble_label(family, len(seeds)), "reason": "%d of %d seeds did not run; the ensemble is not built" % (len(failed), len(seeds))})
            continue
        ens = SC.mean_scores(list(got.values()))
        lab = SC.ensemble_label(family, len(seeds))
        ens["name"], ens["family"] = lab, family
        scores[lab] = ens
        ens_digests[lab] = ens["digest"]
    return scores, members, digests, ens_digests, not_run, data


def _seed_tables(members, data, B):
    out = {}
    for family, got in members.items():
        if not got:
            continue
        el = P.eligibility({l: m["ev"] for l, m in got.items()}, data, B)
        out[family] = {l: {"seed": got[l]["seed"], "digest": got[l]["digest"], **el[l]} for l in got}
    return out


def _stability(pair, members, scores, cal, ev, data, B):
    """Substitute each seed of each ensemble in the pair, one at a time, and re-label. The pair is seed-stable only if no substituted version is DEPENDENT."""
    labels = []
    for side, other in ((pair["a"], pair["b"]), (pair["b"], pair["a"])):
        fam = scores[side].get("family") if side in scores else None
        if not fam or fam not in members:
            continue
        for lab, m in members[fam].items():
            ev2, cal2 = dict(ev), dict(cal)
            ev2[lab], cal2[lab] = m["ev"], m["cal"]
            p = P.pair_analysis(lab, other, data, cal2, ev2, B)
            labels.append({"member": lab, "seed": m["seed"], "other": other, "label": p["label"]})
    counts = {}
    for x in labels:
        counts[x["label"]] = counts.get(x["label"], 0) + 1
    return {"members": labels, "counts": counts, "stable": V.DEPENDENT not in counts}


def validate_expected(doc, bh):
    """An expected-digest document must be the one expected_digests.py writes, for THIS host and platform, with provenance for every digest and an explicit 'blocks' split.
    Anything else (including a bare mapping) is refused, never half-used."""
    def bad(why):
        raise Refused("malformed expected-digest document: %s" % why)
    if not isinstance(doc, dict) or doc.get("schema") != ED.SCHEMA:
        bad("schema is not %s" % ED.SCHEMA)
    for k in ("host", "platform"):
        if not ED.valid_meta(doc.get(k)):
            bad("%s is missing or invalid" % k)
        if doc[k] != bh[k]:
            raise Refused("expected-digest file is for %s %r, the caches are %r" % (k, doc[k], bh[k]))
    dg, pv = doc.get("digests"), doc.get("provenance")
    if not isinstance(dg, dict) or not isinstance(pv, dict) or not isinstance(doc.get("not_comparable"), list):
        bad("digests, provenance and not_comparable are required")
    if set(dg) != set(pv):
        bad("digests and provenance name different scorers")
    for n, d in dg.items():
        p = pv[n]
        if not isinstance(n, str) or not ED.valid_digest(d):
            bad("%r has no valid 16-hex digest" % (n,))
        if not isinstance(p, dict) or p.get("baseline_split") != V.SPLIT:
            bad("%s: baseline split is not explicitly %r" % (n, V.SPLIT))
        if p.get("host") != doc["host"] or p.get("platform") != doc["platform"]:
            bad("%s: provenance host or platform differs from the document" % n)
        if p.get("experiment") not in ("e0b", "e1", "e2", "e3") or not ED.valid_meta(p.get("source_file")) or not ED.valid_meta(p.get("json_path")) \
                or not (isinstance(p.get("source_sha256"), str) and len(p["source_sha256"]) == 64):
            bad("%s: provenance is incomplete" % n)


def study(bh, bw, eh, ew, model, factories=None, expect=None, B=V.RESAMPLES, seed_families=None):
    """-> result dict (no I/O). bh/eh: cache headers, bw/ew: windows. factories: list of (label, constructor); seed_families: list of (family, [(seed, label, constructor)]).
    Both default to the real scorers only when `factories` is None (tests pass their own)."""
    try:
        RE._check_pair(bh, eh)
    except RC.CacheError as e:
        raise Refused(str(e))
    if expect is not None:
        validate_expected(expect, bh)                       # before any scorer runs
    if factories is None:
        factories = SC.default_factories(model)
        seed_families = SC.default_seed_families() if seed_families is None else seed_families
    seed_families = seed_families or []
    scores, members, digests, ens_digests, not_run, data = _run_all(factories, seed_families, bw, ew)
    names = list(scores)
    res = {"schema": V.SCHEMA, "study_version": V.STUDY_VERSION, "host": bh["host"], "platform": bh["platform"],
           "windows": {"eval": len(ew), "eval_benign": sum(1 for w in ew if w["label"] == "benign"), "eval_attack": sum(1 for w in ew if w["label"] == "malicious"),
                       "baseline": len(bw)},
           "constants": {k: getattr(V, k) for k in ("SEED", "RESAMPLES", "BUDGETS", "SPLIT", "RHO_DEPENDENT", "RHO_INDEPENDENT", "RATIO_DEPENDENT", "RATIO_INDEPENDENT_UPPER", "MIN_EXPECTED",
                                                       "MAX_UNDEFINED_SHARE", "SATURATION_SHARE", "INFORMATIVE_MAX_RATIO", "MIN_GAIN", "SUSPICIOUS_AUROC", "PAGE_BUDGET", "QUEUE_BUDGET", "AUROC_ELIGIBLE_LOWER", "FOREST_SEEDS", "SNN_SEEDS")},
           "definitions": V.DEFINITIONS, "amendments": {"A1": V.AMENDMENT, "A2": V.AMENDMENT_A2}, "scorer_digests": digests, "ensemble_digests": ens_digests,
           "scorers": {n: {"describe": scores[n]["describe"]} for n in names}, "not_run": not_run, "excluded": SC.EXCLUDED, "limits": LIMITS}
    res["constants"]["BUDGETS"] = list(V.BUDGETS)
    res["constants"]["FOREST_SEEDS"], res["constants"]["SNN_SEEDS"] = list(V.FOREST_SEEDS), list(V.SNN_SEEDS)
    prov = None
    if expect is not None:
        prov, expect = expect["provenance"], expect["digests"]
    exp = {"provided": expect is not None, "mismatch": [], "checked": [], "provenance": prov}
    if expect is not None:
        for n, want in expect.items():
            if n in digests:
                exp["checked"].append(n)
                if digests[n] != want:
                    exp["mismatch"].append({"scorer": n, "expected": want, "got": digests[n]})
            else:
                exp["mismatch"].append({"scorer": n, "expected": want, "got": None})
    exp["not_verified"] = sorted(n for n in digests if n not in exp["checked"])
    res["expect"] = exp
    if data is None:
        res.update({"eligibility": {}, "duplicates": {}, "eligible": [], "pairs": [], "flagged_benign": {}, "amendment_changes": [], "combination": [], "strongest_single": None, "seed_table": {}})
    else:
        ev = {n: scores[n]["ev"] for n in names}
        cal = {n: scores[n]["cal"] for n in names}
        elig = P.eligibility(ev, data, B)
        dup = P.duplicates(ev, names)
        eligible = [n for n in names if elig[n]["eligible"] and n not in dup]
        res["eligibility"], res["duplicates"], res["eligible"] = elig, dup, eligible
        res["seed_table"] = _seed_tables(members, data, B)
        res["eligibility_all_pairs_note"] = "pairs are computed only among eligible, non-duplicate scorers (seeded scorers as their all-seed ensemble); the number of pairs tested is %d" % (len(eligible) * (len(eligible) - 1) // 2)
        res["pairs"] = P.all_pairs(eligible, data, cal, ev, B)
        res["flagged_benign"] = P.flagged_table(names, data, cal, ev)
        res["amendment_changes"] = [{"a": p["a"], "b": p["b"], "original": p["label_original"], "a1": p["label_a1"], "amended": p["label"]}
                                    for p in res["pairs"] if p["label_changed_by_amendment"] or p["label_changed_by_a2"]]
        strongest = max(eligible, key=lambda n: elig[n]["auroc"]) if eligible else None
        res["strongest_single"] = strongest
        combos = []
        for p in res["pairs"]:
            if p["label"] != V.INDEPENDENT:
                continue
            p["seed_stability"] = _stability(p, members, scores, cal, ev, data, B)
            if not strongest:
                continue
            if p["seed_stability"]["stable"]:
                g = FU.gate(strongest, p["a"], p["b"], data, cal, ev, B=B)
                g["seed_stable"] = True
                combos.append(g)
            else:
                combos.append({"pair": [p["a"], p["b"]], "single": strongest, "passes": False, "seed_stable": False,
                               "note": "not gated: a seed substitution makes this pair DEPENDENT (%s); independence is not seed-robust" % p["seed_stability"]["counts"]})
        res["combination"] = combos
        passed = [c["pair"] for c in combos if c["passes"]]
        res["combination_outcome"] = ("no combination supported: no eligible INDEPENDENT pair" if not combos else
                                     ("gate passed for: %s" % passed if passed else "no combination supported: the gate failed or was not run (seed-unstable) for every independent pair"))
    res["features"] = FS.study(ew, bh["v1_names"], B, v5_names=bh.get("v5_names"))
    return res


DIGEST_KEYS = ("scorer_digests", "ensemble_digests", "seed_table", "eligibility", "duplicates", "eligible", "pairs", "flagged_benign", "combination", "features", "strongest_single")


def digest_core(res):
    """The parts of a result that the run digest covers (so that two runs that differ in any of them are never called the same)."""
    return {k: res.get(k) for k in DIGEST_KEYS}


def evidence(base_cache, eval_cache, host):
    return {"base_cache": file_info(base_cache), "eval_cache": file_info(eval_cache), "host_selector": host}


def _pt(p):
    if not p:
        return "none"
    return "runs %d/%d, benign incidents/day %s" % (p["runs_detected"], p["runs"], None if p["incidents_per_day"] is None else round(p["incidents_per_day"], 2))


def render(res):
    L = ["== M4.2 independence and combination study | host %s | platform %s | schema %s | digest %s" % (res["host"], res["platform"], res["schema"], res["digest"]),
         "inputs: base cache %s (sha256 %s), eval cache %s (sha256 %s)" % (res["input"]["base_cache"]["file"], (res["input"]["base_cache"]["sha256"] or "")[:16],
                                                                           res["input"]["eval_cache"]["file"], (res["input"]["eval_cache"]["sha256"] or "")[:16]),
         "code %s, clean working tree: %s | frozen files checked %d, changed %s" % ((res["code_sha"] or "?")[:12], res["clean_worktree"], len(FZ.FROZEN), res["frozen_changed"]),
         "windows: %s" % res["windows"],
         "study version %s | POST-HOC amendments, not pre-registered: A1 %s | A2 %s" % (res.get("study_version"), res.get("amendments", {}).get("A1", {}).get("rule_1"), res.get("amendments", {}).get("A2", {}).get("rule")), ""]
    L.append("SCORER DIGESTS (compare with the recorded E0b/E1/E2/E3 runs): %s" % json.dumps(res["scorer_digests"], sort_keys=True))
    ex = res["expect"]
    L.append("expected-digest check: %s" % ("NOT CHECKED (no --expect file)" if not ex["provided"] else ("MISMATCH %s" % ex["mismatch"] if ex["mismatch"] else "%d recorded digest(s) match" % len(ex["checked"]))))
    L.append("  VERIFIED against a recorded report: %s" % ex["checked"])
    L.append("  NOT VERIFIED (no recorded digest supplied): %s" % ex["not_verified"])
    for n in res["not_run"]:
        L.append("NOT RUN: %s (%s)" % (n["name"], n["reason"]))
    for n in res["excluded"]:
        L.append("EXCLUDED: %s (%s)" % (n["name"], n["reason"]))
    L += ["", "ELIGIBILITY (run-bootstrap AUROC, lower bound must exceed %.1f; window level, optimistic):" % V.AUROC_ELIGIBLE_LOWER]
    for n, e in res.get("eligibility", {}).items():
        L.append("  %-28s AUROC %s CI %s  %s%s" % (n, None if e["auroc"] is None else round(e["auroc"], 3), None if not e["ci95"] else [round(x, 3) for x in e["ci95"]],
                                                   "ELIGIBLE" if e["eligible"] else "not eligible (%s)" % e["reason"], "  DUPLICATE of %s" % res["duplicates"][n]["of"] if n in res["duplicates"] else ""))
    L += ["eligible scorers used for pairs: %s" % res.get("eligible"), res.get("eligibility_all_pairs_note", "")]
    if res.get("flagged_benign"):
        L += ["", "BENIGN EVALUATION WINDOWS FLAGGED per scorer (flagged/total, fraction; calibration alert rate per day in brackets; SATURATED = at least %.0f%% (A1); MAJORITY = more than half (A2 low power); non-finite scores counted in the total but never flagged):" % (100 * V.SATURATION_SHARE)]
        for s, row in res["flagged_benign"].items():
            L.append("  %-28s %s" % (s, " | ".join("%s/day %d/%d %.3f [cal %s/day]%s%s" % (
                n, c["flagged"], c["benign_windows"], c["fraction"] or 0.0, None if c["calibration_alerts_per_day"] is None else round(c["calibration_alerts_per_day"], 1),
                " SATURATED" if c["saturated"] else (" MAJORITY" if c["majority_flagged"] else ""), " non-finite %d" % c["non_finite"] if c["non_finite"] else "") for n, c in row.items())))
    L += ["", "PAIRS (benign windows; label = pre-registered rules plus POST-HOC amendments A1 and A2; label_a1 = v1 + A1 only; label_original = v1, the unamended label):"]
    if not res.get("pairs"):
        L.append("  none: fewer than two eligible scorers")
    for p in res.get("pairs", []):
        r = p["rho"]
        L.append("  %s x %s: %s%s | |rho| %s CI %s (%s)" % (p["a"], p["b"], p["label"], " (v1 %s, A1 %s)" % (p["label_original"], p["label_a1"]) if (p["label_changed_by_amendment"] or p["label_changed_by_a2"]) else "",
                                                            None if r["abs_rho"] is None else round(r["abs_rho"], 3), None if not r["ci"] else [round(x, 3) for x in r["ci"]], r["status"]))
        for n, c in p["co_alert"].items():
            L.append("      budget %s/day: %s%s%s | flagged A %d (%.3f), B %d (%.3f) of %d; max attainable ratio %s | co-alert %d, expected %.2f, ratio %s CI %s (%s)" % (
                n, c["label"], " [%s]" % c["uninformative_reason"] if c["uninformative_reason"] else "",
                " (v1 %s, A1 %s)" % (c["label_original"], c["label_a1"]) if (c["label_original"] != c["label"] or c["label_a1"] != c["label"]) else "",
                c["alerts_a"], c["fraction_a"] or 0.0, c["alerts_b"], c["fraction_b"] or 0.0, c["n"],
                c["max_attainable_ratio_exact"] if c["max_attainable_ratio"] is None else "%.3f" % c["max_attainable_ratio"],
                c["observed"], c["expected"], None if c["ratio"] is None else round(c["ratio"], 2), None if not c["ci"] else [round(x, 2) for x in c["ci"]], c["status"]))
    if res.get("seed_table"):
        L += ["", "SEEDS (every recorded seed is evaluated; none is selected):"]
        for fam, tab in res["seed_table"].items():
            for lab, e in tab.items():
                L.append("  %-34s seed %-3s digest %s AUROC %s CI %s %s" % (lab, e["seed"], e["digest"], None if e["auroc"] is None else round(e["auroc"], 3),
                                                                           None if not e["ci95"] else [round(x, 3) for x in e["ci95"]], "eligible" if e["eligible"] else "not eligible"))
    L += ["", "COMBINATION: %s" % res.get("combination_outcome", "n/a")]
    for p in res.get("pairs", []):
        if "seed_stability" in p:
            L.append("  seed stability of %s x %s: %s (stable: %s)" % (p["a"], p["b"], p["seed_stability"]["counts"], p["seed_stability"]["stable"]))
    for c in res.get("combination", []):
        if "auroc_diff" not in c:
            L.append("  pair %s: %s" % (c["pair"], c["note"]))
            continue
        L.append("  pair %s vs single %s: gain %s CI %s; passes %s" % (c["pair"], c["single"], None if c["auroc_diff"]["point"] is None else round(c["auroc_diff"]["point"], 4),
                                                                      c["auroc_diff"]["ci"], c["passes"]))
        for lname, lv in c["levels"].items():
            cb, sg = lv["combination"], lv["single"]
            L.append("    %s limit %s/endpoint-day: combination %s | single (same calibration rule) %s | DESCRIPTIVE sensitivity (single tuned on evaluation benign windows; not used by the gate) %s" % (
                lname, lv["limit"], _pt(cb["at_calibration_limit"]), _pt(sg["at_calibration_limit"]), _pt(sg.get("at_combination_realized_rate"))))
        L.append("    failed criteria: %s" % [k for k, v in c["criteria"].items() if not v])
    f = res["features"]
    L += ["", "FEATURES (descriptive; a missing value is never read as zero; v1 has no observed marker so a v1 zero is NOT shown to be genuine):"]
    for src in ("v1_entity", "v5_host"):
        for tag in ("benign", "attack"):
            x = f.get(src, {}).get(tag)
            if not x:
                continue
            L.append("  %s %s: rows %d (with any missing %s); unavailable %s; partially observed %s; constant zero %s; pairs flagged dependent %d of %d (skipped low support %d, interval undefined %d)" % (
                src, tag, x["rows"], x.get("rows_with_any_missing"), x.get("unavailable_features"), x.get("partially_observed_features"), x.get("constant_zero_features"),
                len(x["pairs_flagged_dependent"]), x["pairs_tested"], x["pairs_skipped_low_support"], x["pairs_interval_undefined"]))
            for r_ in x["relations"]:
                L.append("      relation %s = %s x %s: exact %s, holds in %.4f of %d supporting windows (%d blocks), CI %s, violating windows %d" % (
                    r_["b"], r_["b_equals_a_times"], r_["a"], r_["exact"], r_["holds_share"], r_["support_windows"], r_["support_blocks"], r_["holds_share_ci95"], r_["violating_windows"]))
    L += ["", "LIMITS (always printed):"] + ["  - " + x for x in res["limits"]]
    L.append("NOTE: labels describe statistical dependence between scores. They are not detection results.")
    return "\n".join(L)


def build(base_cache, eval_cache, host, model, expect=None, factories=None, B=V.RESAMPLES, seed_families=None):
    bh, bw = RC.load(base_cache)
    eh, ew = RC.load(eval_cache)
    if bh["host"] != host or eh["host"] != host:
        raise Refused("host selector %r does not match the caches (%r, %r)" % (host, bh["host"], eh["host"]))
    res = study(bh, bw, eh, ew, model, factories, expect, B, seed_families)
    res["input"] = evidence(base_cache, eval_cache, host)
    res["input"]["events_sha256"] = {"baseline": bh["events"]["sha256"], "evaluation": eh["events"]["sha256"]}
    res["host"] = bh["host"]
    res["code_sha"] = git_sha()
    res["clean_worktree"] = git_clean()
    res["frozen_changed"] = FZ.check()
    res["digest"] = result_digest(digest_core(res))
    return res


def compare(a, b):
    same_in = (a["input"]["base_cache"].get("sha256") is not None and a["input"]["base_cache"].get("sha256") == b["input"]["base_cache"].get("sha256")
               and a["input"]["eval_cache"].get("sha256") is not None and a["input"]["eval_cache"].get("sha256") == b["input"]["eval_cache"].get("sha256"))
    same_digest = a.get("digest") == b.get("digest")
    same_scorers = a.get("scorer_digests") == b.get("scorer_digests") and a.get("ensemble_digests") == b.get("ensemble_digests")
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
        try:
            with open(a.expect, encoding="utf-8") as fh:
                expect = json.load(fh)
        except (OSError, ValueError) as e:
            print("refused: expected-digest file unreadable or not JSON: %s" % e, file=sys.stderr)
            return 6
    try:
        res = build(a.base_cache, a.eval_cache, a.host, a.model, expect)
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
