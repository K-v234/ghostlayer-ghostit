"""Mutation check for this package. Each mutant is ONE deliberate break of a source line. The package's own test files are run against it; the mutant is KILLED if any test
fails and SURVIVED if all pass (a survivor is a hole in the tests). The original file is restored byte-for-byte after every mutant, even on an error.

  python3 -m model_pipeline.gie.m42.mutation_check            (from the repository root; takes several minutes)

It edits files in place for the duration of each run, so do not run it while another process uses the package."""
from __future__ import annotations

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
TESTS = ["model_pipeline.gie.m42.test_stats", "model_pipeline.gie.m42.test_pairs", "model_pipeline.gie.m42.test_run", "model_pipeline.gie.m42.test_expected"]

# (file, text that must occur exactly once, replacement, what the break means)
MUTANTS = [
    ("stats.py", "avg = (starts + ends - 1) / 2.0 + 1.0", "avg = (starts + ends) / 2.0", "tied ranks not averaged correctly"),
    ("stats.py", "    if ok.sum() < 3:\n        return None\n    a, b = a[ok], b[ok]", "    if ok.sum() < 2:\n        return None\n    a, b = a[ok], b[ok]", "two rows accepted for a correlation"),
    ("stats.py", "if a.min() == a.max() or b.min() == b.max():", "if a.min() == a.max() and b.min() == b.max():", "a constant side accepted"),
    ("stats.py", "(r[y == 1].sum() - n1 * (n1 + 1) / 2.0)", "(r[y == 1].sum() - n1 * (n1 - 1) / 2.0)", "AUROC formula wrong"),
    ("stats.py", "    if expected < V.MIN_EXPECTED:\n        return None", "    if expected <= V.MIN_EXPECTED:\n        return None", "expected-count boundary off by one"),
    ("stats.py", "    if expected < V.MIN_EXPECTED:\n        return None", "    if expected <= 0:\n        return None", "a tiny expected count gives a finite ratio"),
    ("stats.py", "if excl > V.MAX_UNDEFINED_SHARE * B or not vals:", "if excl > 0.5 * B or not vals:", "too many unusable resamples tolerated"),
    ("stats.py", "if bad > V.MAX_UNDEFINED_SHARE * B:", "if bad > 0.9 * B:", "too many unusable correlation resamples tolerated"),
    ("stats.py", "if lo >= V.RHO_DEPENDENT or (ratio_ok and co[\"ci\"][0] >= V.RATIO_DEPENDENT):", "if lo > V.RHO_DEPENDENT or (ratio_ok and co[\"ci\"][0] >= V.RATIO_DEPENDENT):", "dependent rho boundary"),
    ("stats.py", "if lo >= V.RHO_DEPENDENT or (ratio_ok and co[\"ci\"][0] >= V.RATIO_DEPENDENT):", "if lo >= V.RHO_DEPENDENT or (ratio_ok and co[\"ci\"][0] > V.RATIO_DEPENDENT):", "dependent ratio boundary"),
    ("stats.py", "if lo >= V.RHO_DEPENDENT or (ratio_ok and co[\"ci\"][0] >= V.RATIO_DEPENDENT):", "if lo >= V.RHO_DEPENDENT:", "the ratio never makes a pair dependent"),
    ("stats.py", "if hi < V.RHO_INDEPENDENT and ratio_ok", "if hi <= V.RHO_INDEPENDENT and ratio_ok", "independent rho boundary"),
    ("stats.py", "co[\"ci\"][0] <= 1.0 <= co[\"ci\"][1] and co[\"ci\"][1] < V.RATIO_INDEPENDENT_UPPER", "co[\"ci\"][0] <= 1.0 <= co[\"ci\"][1]", "a wide ratio interval counts as independent (the owner's correction)"),
    ("stats.py", "co[\"ci\"][0] <= 1.0 <= co[\"ci\"][1] and co[\"ci\"][1] < V.RATIO_INDEPENDENT_UPPER", "co[\"ci\"][0] <= 1.0 <= co[\"ci\"][1] and co[\"ci\"][1] <= V.RATIO_INDEPENDENT_UPPER", "independent ratio upper boundary"),
    ("stats.py", "co[\"ci\"][0] <= 1.0 <= co[\"ci\"][1] and co[\"ci\"][1] < V.RATIO_INDEPENDENT_UPPER", "1.0 <= co[\"ci\"][1] and co[\"ci\"][1] < V.RATIO_INDEPENDENT_UPPER", "interval need not contain 1 from below"),
    ("stats.py", "co[\"ci\"][0] <= 1.0 <= co[\"ci\"][1] and co[\"ci\"][1] < V.RATIO_INDEPENDENT_UPPER", "co[\"ci\"][0] <= 1.0 and co[\"ci\"][1] < V.RATIO_INDEPENDENT_UPPER", "interval need not contain 1 from above"),
    ("stats.py", "ratio_ok = co[\"ratio\"] is not None and co[\"ci\"] is not None", "ratio_ok = co[\"ratio\"] is not None or co[\"ci\"] is not None", "a ratio without an interval counts as defined"),
    ("stats.py", "if rho[\"status\"] != \"OK\" or rho[\"ci\"] is None:\n        return V.INCONCLUSIVE\n    lo, hi = rho[\"ci\"]", "if rho[\"ci\"] is None:\n        return V.INCONCLUSIVE\n    lo, hi = rho[\"ci\"]", "undefined rho status ignored in the budget label"),
    ("stats.py", "if any(l == V.DEPENDENT for _, l in labs.values()):", "if all(l == V.DEPENDENT for _, l in labs.values()):", "one dependent budget no longer decides"),
    ("stats.py", "    if rho[\"ci\"][0] >= V.RHO_DEPENDENT:\n        return V.DEPENDENT\n    defined", "    if rho[\"ci\"][0] > V.RHO_DEPENDENT:\n        return V.DEPENDENT\n    defined", "pair-level dependent rho boundary"),
    ("stats.py", "if defined and all(l == V.INDEPENDENT for l in defined):", "if defined and any(l == V.INDEPENDENT for l in defined):", "one independent budget is enough"),
    ("stats.py", "if defined and all(l == V.INDEPENDENT for l in defined):", "if all(l == V.INDEPENDENT for l in defined):", "no defined budget still counts as independent"),
    ("stats.py", "if not np.array_equal(nza, nzb) or int(nza.sum()) < V.MIN_SUPPORT:", "if int(nza.sum()) < V.MIN_SUPPORT:", "zero pattern not compared in the exact-multiple test"),
    ("stats.py", "if not np.array_equal(nza, nzb) or int(nza.sum()) < V.MIN_SUPPORT:", "if not np.array_equal(nza, nzb) or int(nza.sum()) < 1:", "support requirement removed in the exact-multiple test"),
    ("stats.py", "np.all(np.abs(r - c) <= V.RATIO_TOL * abs(c))", "np.all(np.abs(r - c) <= 1e-3 * abs(c))", "exact-multiple tolerance loosened"),
    ("stats.py", "ci = interval(d) if len(d) >= 0.95 * B else None", "ci = interval(d)", "a paired interval from too few resamples accepted"),
    ("pairs.py", "ok = bool(lo is not None and lo > V.AUROC_ELIGIBLE_LOWER and not sus)", "ok = bool(lo is not None and lo > V.AUROC_ELIGIBLE_LOWER)", "a perfectly separating scorer stays eligible"),
    ("pairs.py", "ok = bool(lo is not None and lo > V.AUROC_ELIGIBLE_LOWER and not sus)", "ok = bool(lo is not None and lo > 0.0 and not sus)", "eligibility bound lowered"),
    ("pairs.py", "sus = bool(r[\"auroc\"] is not None and r[\"auroc\"] >= V.SUSPICIOUS_AUROC)", "sus = False", "label leakage never flagged"),
    ("pairs.py", "    return np.isfinite(s) & (s > thr)", "    return np.isfinite(s) & (s >= thr)", "alerts at the threshold itself"),
    ("pairs.py", "rho = S.boot_abs_spearman(ea[ben], eb[ben], groups, B, seed)", "rho = S.boot_abs_spearman(ea, eb, [data.groups[i] for i in range(len(ea))], B, seed)", "attack windows enter the correlation"),
    ("pairs.py", "            c = S.exact_multiple(scores[a], scores[b])\n            if c is not None:", "            c = None\n            if c is not None:", "duplicates never detected"),
    ("fusion.py", "return [float(\"nan\") if (math.isnan(x) or math.isnan(y)) else min(x, y) for x, y in zip(ua, ub)]", "return [float(\"nan\") if (math.isnan(x) or math.isnan(y)) else max(x, y) for x, y in zip(ua, ub)]", "corroboration uses max instead of min"),
    ("fusion.py", "return [float(\"nan\") if (math.isnan(x) or math.isnan(y)) else min(x, y) for x, y in zip(ua, ub)]", "return [float(\"nan\") if (math.isnan(x) or math.isnan(y)) else x + y for x, y in zip(ua, ub)]", "scores are summed"),
    ("fusion.py", "<= V.WINDOW_S + 1e-6", "<= 1e9", "non-consecutive windows counted as neighbours"),
    ("fusion.py", "crit = {\"gain_at_least\": bool(diff[\"point\"] is not None and diff[\"point\"] >= V.MIN_GAIN),", "crit = {\"gain_at_least\": bool(diff[\"point\"] is not None and diff[\"point\"] > 0),", "minimum gain constant ignored"),
    ("featurestudy.py", "if ci and ci[0] >= V.RHO_DEPENDENT:", "if ci and ci[0] >= 2.0:", "dependent feature pairs never flagged"),
    ("scorers.py", "round(x, 9)", "round(x, 3)", "score digest rounding differs from research_eval"),
    ("scorers.py", "cal_s, fit_s, ev_s = cand.score_windows(cal), cand.score_windows(fit), cand.score_windows(ev)", "ev_s, fit_s, cal_s = cand.score_windows(ev), cand.score_windows(fit), cand.score_windows(cal)", "scoring order differs from research_eval"),
    ("run_m42.py", "eligible = [n for n in names if elig[n][\"eligible\"] and n not in dup]", "eligible = [n for n in names if elig[n][\"eligible\"] or n not in dup]", "ineligible or duplicate scorers enter pairs"),
    ("run_m42.py", "strongest = max(eligible, key=lambda n: elig[n][\"auroc\"]) if eligible else None", "strongest = min(eligible, key=lambda n: elig[n][\"auroc\"]) if eligible else None", "the weakest scorer is the comparison"),
    ("run_m42.py", "if digests[n] != want:", "if digests[n] == want:", "expected-digest comparison inverted"),
    ("run_m42.py", "return 5 if res[\"expect\"][\"mismatch\"] else 0", "return 0", "a digest mismatch does not fail the run"),
    ("run_m42.py", "    if os.path.exists(jp) or os.path.exists(tp):", "    if False:", "existing outputs are overwritten"),
    ("run_m42.py", "    if FZ.check():\n        print(\"frozen files changed BEFORE the run", "    if False:\n        print(\"frozen files changed BEFORE the run", "the frozen check before the run is skipped"),
    ("run_m42.py", "    if res[\"frozen_changed\"]:\n        print(", "    if False:\n        print(", "the frozen check after the run is skipped"),
    ("run_m42.py", "\"reproducible\": same_in and same_digest and same_scorers and same_const and same_code and same_ver and clean and same_host}", "\"reproducible\": same_digest and same_scorers}", "reproducible ignores most conditions"),
    ("run_m42.py", "same_in = (a[\"input\"][\"base_cache\"].get(\"sha256\") is not None and a[\"input\"][\"base_cache\"].get(\"sha256\") == b[\"input\"][\"base_cache\"].get(\"sha256\")\n               and a[\"input\"][\"eval_cache\"].get(\"sha256\") is not None and a[\"input\"][\"eval_cache\"].get(\"sha256\") == b[\"input\"][\"eval_cache\"].get(\"sha256\"))", "same_in = (a[\"input\"][\"base_cache\"].get(\"sha256\") == b[\"input\"][\"base_cache\"].get(\"sha256\")\n               and a[\"input\"][\"eval_cache\"].get(\"sha256\") == b[\"input\"][\"eval_cache\"].get(\"sha256\"))", "missing input hashes count as the same"),
    ("run_m42.py", "same_scorers = a.get(\"scorer_digests\") == b.get(\"scorer_digests\")", "same_scorers = True", "scorer digests never compared"),
    ("run_m42.py", "same_const = a.get(\"constants\") == b.get(\"constants\")", "same_const = True", "constants never compared"),
    ("run_m42.py", "clean = a.get(\"clean_worktree\") is True and b.get(\"clean_worktree\") is True", "clean = a.get(\"clean_worktree\") is True or b.get(\"clean_worktree\") is True", "one clean tree is enough"),
    ("run_m42.py", "same_host = isinstance(a.get(\"host\"), str) and bool(a.get(\"host\")) and a.get(\"host\") == b.get(\"host\")", "same_host = a.get(\"host\") == b.get(\"host\")", "an empty or missing host counts as the same"),
    ("run_m42.py", "same_code = isinstance(a.get(\"code_sha\"), str) and bool(a.get(\"code_sha\")) and a.get(\"code_sha\") == b.get(\"code_sha\")", "same_code = a.get(\"code_sha\") == b.get(\"code_sha\")", "a missing code SHA counts as the same"),
    ("run_m42.py", "same_ver = isinstance(a.get(\"study_version\"), str) and bool(a.get(\"study_version\")) and a.get(\"study_version\") == b.get(\"study_version\")", "same_ver = a.get(\"study_version\") == b.get(\"study_version\")", "a missing study version counts as the same"),
    ("run_m42.py", "return out.returncode == 0 and out.stdout.strip() == \"\"", "return out.returncode == 0", "a dirty tree counts as clean"),
    ("run_m42.py", "except (OSError, subprocess.SubprocessError):\n        return False\n\n\ndef canon", "except (OSError, subprocess.SubprocessError):\n        return True\n\n\ndef canon", "an unreadable tree counts as clean"),
    ("frozen.py", "return [rel for rel, want in FROZEN.items() if now[rel] != want]", "return []", "the frozen check always passes"),
    # matched operating points and the two D-C limits (review item 1 and 4)
    ("fusion.py", "        if r <= limit + 1e-12:\n            return t, r, resolvable", "        if r < limit - 1e-12:\n            return t, r, resolvable", "calibration limit boundary made strict"),
    ("fusion.py", "        if r <= limit + 1e-12:\n            return t, r, resolvable", "        if r <= limit * 4:\n            return t, r, resolvable", "calibration limit loosened"),
    ("fusion.py", "resolvable = limit >= DAY_S / data.cal_span", "resolvable = limit > DAY_S / data.cal_span", "resolvable boundary"),
    ("fusion.py", "    for t in [vals[0] - 1.0] + vals:                      # ascending: the first acceptable threshold is the most permissive", "    for t in reversed([vals[0] - 1.0] + vals):", "the least permissive threshold is chosen"),
    ("fusion.py", "        if _starts(ws[f], runs[f]) * DAY_S / data.ben_span <= target + 1e-12:", "        if _starts(ws[f], runs[f]) * DAY_S / data.ben_span < target - 1e-12:", "realized-rate boundary made strict"),
    ("fusion.py", "    brk = np.diff(flagged_ws) > GAP_S", "    brk = np.diff(flagged_ws) >= GAP_S", "incident merge gap boundary"),
    ("fusion.py", "        brk = brk | (flagged_run[1:] != flagged_run[:-1])", "        brk = brk", "incidents merge across runs"),
    ("fusion.py", "    return 1 + int(brk.sum())", "    return int(brk.sum())", "incident count off by one"),
    ("fusion.py", "    return ((\"page_grade\", V.PAGE_BUDGET), (\"review_queue\", V.QUEUE_BUDGET))", "    return ((\"page_grade\", V.QUEUE_BUDGET), (\"review_queue\", V.QUEUE_BUDGET))", "page-grade limit replaced by the queue limit"),
    ("fusion.py", "(\"page_grade\", V.PAGE_BUDGET), (\"review_queue\", V.QUEUE_BUDGET))", "(\"review_queue\", V.QUEUE_BUDGET),)", "page-grade level dropped"),
    ("fusion.py", "cp[\"incidents_per_day\"] <= limit)", "cp[\"incidents_per_day\"] <= limit * 100)", "combination may exceed the limit"),
    ("fusion.py", "cp[\"incidents_per_day\"] <= limit)", "cp[\"incidents_per_day\"] < limit)", "combination within-limit boundary"),
    ("fusion.py", "\"gain_interval_above_zero\": bool(diff[\"ci\"] is not None and diff[\"ci\"][0] > 0)}", "\"gain_interval_above_zero\": True}", "gain interval not required"),
    ("fusion.py", "sing = matched(cal_scores[single_name], ev_scores[single_name], data, limit, None if cp is None else cp[\"incidents_per_day\"])", "sing = matched(cal_scores[single_name], ev_scores[single_name], data, limit, None)", "single never matched to the realized rate"),
    ("fusion.py", "idx = np.array(ben, dtype=int)", "idx = np.array(ben[::2], dtype=int)", "benign windows dropped from incident counting"),
    # seeds (review item 2)
    ("run_m42.py", "        if failed:          # an ensemble over fewer seeds than the protocol would be a silent narrowing: it is not built", "        if False:", "an ensemble over fewer seeds is built silently"),
    ("run_m42.py", "            if p[\"seed_stability\"][\"stable\"]:", "            if True:", "seed-unstable pairs are gated"),
    ("run_m42.py", "    return {\"members\": labels, \"counts\": counts, \"stable\": V.DEPENDENT not in counts}", "    return {\"members\": labels, \"counts\": counts, \"stable\": True}", "seed stability never fails"),
    ("run_m42.py", "            p = P.pair_analysis(lab, other, data, cal2, ev2, B)", "            p = P.pair_analysis(lab, other, data, cal, ev, B) if False else P.pair_analysis(side, other, data, cal, ev, B)", "the seed member is not substituted"),
    ("run_m42.py", "        if p[\"label\"] != V.INDEPENDENT:\n                continue", "        if p[\"label\"] == V.DEPENDENT:\n                continue", "inconclusive pairs are combined"),
    ("run_m42.py", "        el = P.eligibility({l: m[\"ev\"] for l, m in got.items()}, data, B)", "        el = P.eligibility({l: m[\"ev\"] for l, m in list(got.items())[:1]}, data, B)", "only the first seed is reported"),
    ("scorers.py", "        out[k] = [float(x) for x in arr.mean(axis=0)]", "        out[k] = [float(x) for x in np.nanmean(arr, axis=0)]", "ensemble ignores a missing seed value"),
    ("scorers.py", "        out[k] = [float(x) for x in arr.mean(axis=0)]", "        out[k] = [float(x) for x in np.median(arr, axis=0)]", "ensemble is a median, not the mean"),
    ("vocab.py", "FOREST_SEEDS = (42, 1, 2, 3, 4)", "FOREST_SEEDS = (42, 1, 2)", "forest seeds narrowed"),
    ("vocab.py", "SNN_SEEDS = (7, 11, 13, 17, 19, 23, 29, 31, 37, 41)", "SNN_SEEDS = (7, 11, 13)", "SNN seeds narrowed"),
    ("scorers.py", "    return \"%s_mean_of_%d_seeds\" % (family, n)", "    return \"%s_mean_of_seeds\" % family", "ensemble label loses the seed count"),
    # feature observability and uncertainty (review item 5)
    ("featurestudy.py", "        rows.append([float(v) if (bool(k) and v is not None and np.isfinite(float(v))) else np.nan for v, k in zip(x, m)])", "        rows.append([float(v) if (v is not None and np.isfinite(float(v))) else np.nan for v, k in zip(x, m)])", "the observed mask is ignored"),
    ("featurestudy.py", "        rows.append([float(v) if (bool(k) and v is not None and np.isfinite(float(v))) else np.nan for v, k in zip(x, m)])", "        rows.append([float(v) if (bool(k) and v is not None and np.isfinite(float(v))) else 0.0 for v, k in zip(x, m)])", "unobserved is read as zero"),
    ("featurestudy.py", "            rows.append([np.nan if x is None else float(x) for x in v])", "            rows.append([0.0 if x is None else float(x) for x in v])", "a missing v1 value is read as zero"),
    ("featurestudy.py", "    if obs == 0:\n        rec[\"class\"] = UNAVAILABLE", "    if obs == -1:\n        rec[\"class\"] = UNAVAILABLE", "unavailable is not detected"),
    ("featurestudy.py", "    if obs < n:\n        rec[\"class\"] = PARTIAL", "    if obs < 0:\n        rec[\"class\"] = PARTIAL", "partial observation is not detected"),
    ("featurestudy.py", "        rec[\"class\"] = CONST_ZERO if v[0] == 0 else CONST_NONZERO", "        rec[\"class\"] = CONST_ZERO", "a constant non-zero feature is called zero"),
    ("featurestudy.py", "            rec[\"zero_is_genuine\"] = zero_note", "            rec[\"zero_is_genuine\"] = True", "a v1 zero is claimed genuine"),
    ("featurestudy.py", "    keep = [j for j in range(X.shape[1]) if prof[names[j]][\"class\"] in (VARIABLE, PARTIAL)]", "    keep = [j for j in range(X.shape[1])]", "constant and unavailable features are correlated"),
    ("featurestudy.py", "    keep = [j for j in range(X.shape[1]) if prof[names[j]][\"class\"] in (VARIABLE, PARTIAL)]", "    keep = [j for j in range(X.shape[1]) if prof[names[j]][\"class\"] == VARIABLE]", "partially observed features are dropped silently"),
    ("featurestudy.py", "                    if int(both.sum()) < V.MIN_SUPPORT:", "                    if int(both.sum()) < 1:", "low-support pairs are computed"),
    ("featurestudy.py", "                        rec[\"pairs_skipped_low_support\"] += 1", "                        pass", "low-support pairs are not counted"),
    ("featurestudy.py", "\"windows_excluded_missing\": int(len(X) - both.sum())", "\"windows_excluded_missing\": 0", "excluded windows are not counted"),
    ("featurestudy.py", "    rec[\"rows_with_any_missing\"] = int((~np.isfinite(X)).any(axis=1).sum())", "    rec[\"rows_with_any_missing\"] = 0", "rows with missing values are not counted"),
    ("featurestudy.py", "    if int(supp.sum()) < V.MIN_SUPPORT:\n        return None", "    if int(supp.sum()) < 1:\n        return None", "relation support requirement removed"),
    ("featurestudy.py", "    if share < NEAR_SHARE:\n        return None", "    if share < 0.0:\n        return None", "weak relations are reported"),
    ("featurestudy.py", "    if share < NEAR_SHARE:\n        return None", "    if share < 1.0:\n        return None", "near-exact relations are dropped"),
    ("featurestudy.py", "\"exact\": bool(h.all())", "\"exact\": True", "a near-exact relation is called exact"),
    ("featurestudy.py", "(1.0 - 0.025 ** (1.0 / len(blocks))) if (viol_blocks == 0 and blocks) else None", "(1.0 - 0.025 ** (1.0 / len(blocks))) if blocks else None", "a violation bound is reported despite violations"),
    ("featurestudy.py", "    supp = (a != 0) | (b != 0)\n    if int", "    supp = (a != 0) & (b != 0)\n    if int", "support counts only windows where both are non-zero"),
    ("featurestudy.py", "    holds = both & (np.abs(b - c * a) <= V.RATIO_TOL * np.abs(c * a) + 0.0)", "    holds = both & (np.abs(b - c * a) <= 1e-1 * np.abs(c * a))", "relation tolerance loosened"),
    # expected digests (review item 3)
    ("expected_digests.py", "            if label in digests and digests[label] != digest:", "            if False:", "conflicting recorded digests are accepted"),
    ("expected_digests.py", "    if len(hosts) > 1 or len(platforms) > 1:", "    if False:", "mixed hosts or platforms are accepted"),
    ("expected_digests.py", "        if v != \"snn\":\n            continue", "        if False:\n            continue", "memory ablations are read as m42 scorers"),
    ("expected_digests.py", "    if os.path.exists(a.out):", "    if False:", "the output can be overwritten"),
    ("expected_digests.py", "            digests[label] = digest\n            prov[label] = rec", "            digests[label] = digest", "provenance is not recorded"),
    ("run_m42.py", "    exp[\"not_verified\"] = sorted(n for n in digests if n not in exp[\"checked\"])", "    exp[\"not_verified\"] = []", "unverified scorers are not reported"),
    # review round 2: calibration-only primary gate, run boundaries in calibration counting, stricter digest provenance
    ("fusion.py", "    fl = np.isfinite(s) & (s > thr)\n    return _starts(ws[fl], runs[fl]) * DAY_S / span if span else None", "    fl = np.isfinite(s) & (s >= thr)\n    return _starts(ws[fl], runs[fl]) * DAY_S / span if span else None", "calibration alerts at the threshold"),
    ("fusion.py", "    return _starts(ws[fl], runs[fl]) * DAY_S / span if span else None", "    return _starts(ws[fl]) * DAY_S / span if span else None", "calibration incidents merge across runs"),
    ("fusion.py", "        order = np.lexsort((ws, runs))", "        order = np.argsort(ws, kind=\"stable\")", "calibration windows ordered by time only"),
    ("fusion.py", "        code = {r: i for i, r in enumerate(sorted(set(rid)))}", "        code = {r: 0 for r in rid}", "all calibration windows in one run"),
    ("fusion.py", "        crit[\"%s_recall_not_below_single_calibration_matched\" % lname] = bool(cp is not None and cp[\"runs_detected\"] >= base)", "        crit[\"%s_recall_not_below_single_calibration_matched\" % lname] = bool(cp is not None and cp[\"runs_detected\"] > base)", "equal recall rejected"),
    ("fusion.py", "        crit[\"%s_recall_not_below_single_calibration_matched\" % lname] = bool(cp is not None and cp[\"runs_detected\"] >= base)", "        crit[\"%s_recall_not_below_single_calibration_matched\" % lname] = True", "recall not required"),
    ("fusion.py", "        base = sc[\"runs_detected\"] if sc else 0", "        base = sc[\"runs_detected\"] if sc else 10 ** 6", "a single without a threshold counts as perfect"),
    ("fusion.py", "        base = sc[\"runs_detected\"] if sc else 0", "        base = sr[\"runs_detected\"] if sr else 0", "evaluation-side matching selects the primary comparison"),
    ("fusion.py", "            ok &= cp[\"by_behaviour_detected\"].get(fam, 0) >= k", "            ok &= cp[\"by_behaviour_detected\"].get(fam, 0) > k", "equal family recall rejected"),
    ("fusion.py", "            ok &= cp[\"by_behaviour_detected\"].get(fam, 0) >= k", "            ok &= True", "family regression ignored"),
    ("fusion.py", "\"criteria\": crit, \"passes\": all(crit.values()),", "\"criteria\": crit, \"passes\": all(crit.values()) and all(v[\"recall_not_below\"] for v in sens.values()),", "the descriptive sensitivity can fail the gate"),
    ("fusion.py", "\"criteria\": crit, \"passes\": all(crit.values()),", "\"criteria\": dict(crit, **{k + \"_sensitivity\": v[\"recall_not_below\"] for k, v in sens.items()}), \"passes\": all(crit.values()),", "the descriptive sensitivity is listed as a criterion"),
    ("fusion.py", "        sing = matched(cal_scores[single_name], ev_scores[single_name], data, limit, None if cp is None else cp[\"incidents_per_day\"])", "        sing = matched(cal_scores[single_name], ev_scores[single_name], data, limit, None)", "sensitivity never computed"),
    ("expected_digests.py", "            if split != V.SPLIT:", "            if split is not None and split != V.SPLIT:", "a missing split is treated as comparable"),
    ("expected_digests.py", "            if split != V.SPLIT:", "            if False:", "a different split is used"),
    ("expected_digests.py", "            if not meta_ok:", "            if False:", "a report without host or platform is used"),
    ("expected_digests.py", "            if not valid_digest(digest):", "            if False:", "an invalid recorded digest is used"),
    ("expected_digests.py", "    return prov.get(\"baseline_split\") if isinstance(prov, dict) else None", "    return prov.get(\"baseline_split\") if isinstance(prov, dict) else V.SPLIT", "the split is assumed when the report does not state it"),
    ("expected_digests.py", "    return isinstance(x, str) and bool(x.strip())", "    return True", "any host or platform value is valid"),
    ("expected_digests.py", "    return isinstance(x, str) and len(x) == 16 and set(x) <= HEX16", "    return isinstance(x, str)", "any digest string is valid"),
    ("expected_digests.py", "yield \"e3_snn_seed%d\" % ps[\"seed\"], ps[\"digest\"], _split_of(doc, None),", "yield \"e3_snn_seed%d\" % ps[\"seed\"], ps[\"digest\"], V.SPLIT,", "the E3 split is assumed for the seeds"),
    ("expected_digests.py", "yield \"e3_\" + b, body[\"digest\"], _split_of(doc, None),", "yield \"e3_\" + b, body[\"digest\"], V.SPLIT,", "the E3 split is assumed for the baselines"),
    ("run_m42.py", "    if not isinstance(doc, dict) or doc.get(\"schema\") != ED.SCHEMA:", "    if not isinstance(doc, dict):", "the schema is not checked"),
    ("run_m42.py", "        if not ED.valid_meta(doc.get(k)):", "        if False:", "a missing host or platform is accepted"),
    ("run_m42.py", "        if doc[k] != bh[k]:", "        if doc.get(k) not in (None, bh[k]) and False:", "an expected file for another host or platform is accepted"),
    ("run_m42.py", "    if set(dg) != set(pv):", "    if False:", "digests without provenance are accepted"),
    ("run_m42.py", "        if not isinstance(p, dict) or p.get(\"baseline_split\") != V.SPLIT:", "        if not isinstance(p, dict):", "the provenance split is not checked"),
    ("run_m42.py", "        if p.get(\"host\") != doc[\"host\"] or p.get(\"platform\") != doc[\"platform\"]:", "        if False:", "provenance host or platform is not checked"),
    ("run_m42.py", "        if not isinstance(n, str) or not ED.valid_digest(d):", "        if not isinstance(n, str):", "the digest format is not checked"),
    ("run_m42.py", "    if expect is not None:\n        validate_expected(expect, bh)                       # before any scorer runs", "    if False:\n        validate_expected(expect, bh)", "the expected document is not validated"),
    ("run_m42.py", "            print(\"refused: expected-digest file unreadable or not JSON: %s\" % e, file=sys.stderr)\n            return 6", "            print(\"refused: expected-digest file unreadable or not JSON: %s\" % e, file=sys.stderr)\n            return 0", "an unreadable expected file is ignored"),
    # review round 3: neighbourhoods never cross runs
    ("fusion.py", "runs[order[q]] == runs[i] and abs(", "abs(", "neighbours taken from other runs"),
    ("fusion.py", "    order = sorted(range(len(ws)), key=lambda i: (runs[i], ws[i]))", "    order = sorted(range(len(ws)), key=lambda i: ws[i])", "neighbourhood ordered by time only"),
    ("fusion.py", "    runs = [None] * len(ws) if runs is None else [str(r) for r in runs]", "    runs = [None] * len(ws)", "run ids ignored in the neighbourhood"),
    ("fusion.py", "    runs = [None] * len(ws) if runs is None else [str(r) for r in runs]", "    runs = [None] * len(ws) if runs is None else list(runs)", "run ids compared without normalisation"),
    ("fusion.py", "    return comb(a_cal, b_cal, ws_cal, runs_cal), comb(a_other, b_other, ws_other, runs_other)", "    return comb(a_cal, b_cal, ws_cal, None), comb(a_other, b_other, ws_other, runs_other)", "calibration path ignores runs"),
    ("fusion.py", "    return comb(a_cal, b_cal, ws_cal, runs_cal), comb(a_other, b_other, ws_other, runs_other)", "    return comb(a_cal, b_cal, ws_cal, runs_cal), comb(a_other, b_other, ws_other, None)", "evaluation path ignores runs"),
    ("fusion.py", "ws_ev, ws_cal, run_ev, run_cal)", "ws_ev, ws_cal, None, None)", "the gate does not pass run ids"),
    ("fusion.py", "ws_ev, ws_cal, run_ev, run_cal)", "ws_ev, ws_cal, run_cal, run_ev)", "the gate swaps calibration and evaluation run ids"),
    ("fusion.py", "    if len(runs) != len(ws) or len(u) != len(ws):", "    if False:", "length mismatch accepted"),
    # post-hoc saturation amendment M4.2-A1
    ("stats.py", "return max(a, b) >= Fraction(str(V.SATURATION_SHARE)) * n", "return max(a, b) > Fraction(str(V.SATURATION_SHARE)) * n", "saturation boundary made strict"),
    ("stats.py", "return max(a, b) >= Fraction(str(V.SATURATION_SHARE)) * n", "return min(a, b) >= Fraction(str(V.SATURATION_SHARE)) * n", "saturation needs both scorers instead of either"),
    ("stats.py", "return max(a, b) >= Fraction(str(V.SATURATION_SHARE)) * n", "return max(a, b) >= Fraction(str(V.SATURATION_SHARE)) * (n + 1)", "saturation denominator off by one"),
    ("stats.py", "    if not n or a is None or b is None:\n        return False\n    return max(a, b)", "    if a is None or b is None:\n        return False\n    return max(a, b)", "an empty sample counts as saturated"),
    ("stats.py", "    if rule in (V.RULE_A1, V.RULE_A2) and is_saturated(co):", "    if is_saturated(co):", "the original (v1) label is no longer reproducible"),
    ("stats.py", "    if rule in (V.RULE_A1, V.RULE_A2) and is_saturated(co):", "    if rule == V.RULE_A2 and is_saturated(co):", "the A1 label no longer applies saturation"),
    ("stats.py", "    if uninformative_reason(co, rule) is not None:\n        return V.UNINFORMATIVE", "    if uninformative_reason(co, rule) is not None:\n        return V.INCONCLUSIVE", "an uninformative row is INCONCLUSIVE instead of UNINFORMATIVE"),
    ("stats.py", "    if uninformative_reason(co, rule) is not None:\n        return V.UNINFORMATIVE", "    if False:\n        return V.UNINFORMATIVE", "the informativeness rules are switched off"),
    ("stats.py", "        return \"saturated\"", "        return \"low_power\"", "a saturated row is reported as low power"),
    ("stats.py", "    if rule == V.RULE_A2 and is_low_power(co):", "    if is_low_power(co):", "the low-power rule applies to v1 and A1 too"),
    ("stats.py", "    if rule == V.RULE_A2 and is_low_power(co):", "    if rule in (V.RULE_A1, V.RULE_A2) and is_low_power(co):", "the low-power rule applies to A1 too"),
    ("stats.py", "    if rule not in V.RULES:\n        raise ValueError", "    if False:\n        raise ValueError", "an unknown rule set is accepted"),
    ("stats.py", "    return r is not None and r < Fraction(str(V.INFORMATIVE_MAX_RATIO))", "    return r is not None and r <= Fraction(str(V.INFORMATIVE_MAX_RATIO))", "low-power boundary made inclusive (exactly 2 is uninformative)"),
    ("stats.py", "    return r is not None and r < Fraction(str(V.INFORMATIVE_MAX_RATIO))", "    return r is not None and r < 1", "low-power bound lowered to 1"),
    ("stats.py", "    return Fraction(n, m)", "    return Fraction(n, m + 1)", "max attainable ratio off by one"),
    ("stats.py", "    m = max(a, b)\n    if m == 0:\n        return None\n    return Fraction(n, m)", "    m = min(a, b)\n    if m == 0:\n        return None\n    return Fraction(n, m)", "max attainable ratio uses the smaller alert count"),
    ("stats.py", "    m = max(a, b)\n    if m == 0:\n        return None\n    return Fraction(n, m)", "    m = max(a, b)\n    return Fraction(n, m)", "zero alerts are not handled"),
    ("stats.py", " and co[\"ci\"] is not None and l != V.UNINFORMATIVE]", " and co[\"ci\"] is not None]", "uninformative rows count toward independence"),
    ("pairs.py", "per_orig[str(n)] = (co, S.label_budget(rho, co, rule=V.RULE_V1))", "per_orig[str(n)] = (co, S.label_budget(rho, co))", "the original label is computed with the amendments"),
    ("pairs.py", "per_orig[str(n)] = (co, S.label_budget(rho, co, rule=V.RULE_V1))", "per_orig[str(n)] = (co, S.label_budget(rho, co, rule=V.RULE_A1))", "the original label is computed with A1"),
    ("pairs.py", "per_a1[str(n)] = (co, S.label_budget(rho, co, rule=V.RULE_A1))", "per_a1[str(n)] = (co, S.label_budget(rho, co))", "the A1 label is computed with A2"),
    ("pairs.py", "per_a1[str(n)] = (co, S.label_budget(rho, co, rule=V.RULE_A1))", "per_a1[str(n)] = (co, S.label_budget(rho, co, rule=V.RULE_V1))", "the A1 label is computed without A1"),
    ("pairs.py", "\"label_changed_by_a2\": label != label_a1", "\"label_changed_by_a2\": True", "every pair is reported as changed by A2"),
    ("pairs.py", "\"non_finite_benign\": non_finite", "\"non_finite_benign\": {\"a\": 0, \"b\": 0}", "the pair never reports non-finite scores"),
    ("pairs.py", "non_finite = {\"a\": int((~np.isfinite(ea[ben])).sum()), \"b\": int((~np.isfinite(eb[ben])).sum())}", "non_finite = {\"a\": int((~np.isfinite(ea)).sum()), \"b\": int((~np.isfinite(eb)).sum())}", "attack windows enter the pair's non-finite count"),
    ("pairs.py", "nonfin = int((~np.isfinite(fl[ben])).sum())", "nonfin = int((~np.isfinite(fl)).sum())", "attack windows enter the non-finite count"),
    ("pairs.py", "\"majority_flagged\": 2 * k > tot", "\"majority_flagged\": 2 * k >= tot", "exactly half counted as a majority"),
    ("pairs.py", "\"calibration_alerts_per_day\": th[n][\"calibration_alerts_per_day\"],", "\"calibration_alerts_per_day\": None,", "the calibration alert rate is never reported in the flagged table"),
    ("pairs.py", "\"calibration_alerts_per_day_a\": ta[float(n)][\"calibration_alerts_per_day\"]", "\"calibration_alerts_per_day_a\": tb[float(n)][\"calibration_alerts_per_day\"]", "a pair row reports the other scorer's calibration rate"),
    ("pairs.py", "scored = tot - nonfin", "scored = tot", "scored windows include non-finite scores"),
    ("pairs.py", "\"max_attainable_ratio_exact\": _s(S.max_attainable_ratio(c))", "\"max_attainable_ratio_exact\": None", "the exact max attainable ratio is never reported"),
    ("pairs.py", "\"uninformative_reason\": S.uninformative_reason(c),", "\"uninformative_reason\": None,", "the reason a row is uninformative is never reported"),
    ("pairs.py", "\"label_changed_by_amendment\": label != label_original", "\"label_changed_by_amendment\": True", "every pair is reported as changed"),
    ("pairs.py", "f = flags(fl, th[n][\"threshold\"])[ben]", "f = flags(fl, th[n][\"threshold\"])", "attack windows enter the flagged table"),
    ("pairs.py", "\"saturated\": S.is_saturated({\"n\": tot, \"alerts_a\": k, \"alerts_b\": 0})", "\"saturated\": False", "the flagged table never marks saturation"),
    ("pairs.py", "\"saturated\": S.is_saturated(c),", "\"saturated\": False,", "a pair row never marks saturation"),
    ("run_m42.py", "res[\"flagged_benign\"] = P.flagged_table(names, data, cal, ev)", "res[\"flagged_benign\"] = P.flagged_table(eligible, data, cal, ev)", "the flagged table omits ineligible scorers"),
    ("run_m42.py", "for p in res[\"pairs\"] if p[\"label_changed_by_amendment\"] or p[\"label_changed_by_a2\"]]", "for p in res[\"pairs\"] if True]", "unchanged pairs listed as changed by the amendments"),
    ("run_m42.py", "\"pairs\", \"flagged_benign\", \"combination\"", "\"pairs\", \"combination\"", "the flagged table is not covered by the result digest"),
    ("run_m42.py", "\"MAX_UNDEFINED_SHARE\", \"SATURATION_SHARE\", \"INFORMATIVE_MAX_RATIO\", \"MIN_GAIN\"", "\"MAX_UNDEFINED_SHARE\", \"SATURATION_SHARE\", \"MIN_GAIN\"", "the A2 constant is not compared between runs"),
    ("run_m42.py", "\"MAX_UNDEFINED_SHARE\", \"SATURATION_SHARE\", \"INFORMATIVE_MAX_RATIO\", \"MIN_GAIN\"", "\"MAX_UNDEFINED_SHARE\", \"INFORMATIVE_MAX_RATIO\", \"MIN_GAIN\"", "the A1 constant is not compared between runs"),
    ("vocab.py", "SATURATION_SHARE = 0.95 ", "SATURATION_SHARE = 0.99 ", "saturation share changed"),
    ("vocab.py", "INFORMATIVE_MAX_RATIO = RATIO_DEPENDENT ", "INFORMATIVE_MAX_RATIO = 1.0 ", "informative ratio bound changed"),
    ("vocab.py", "RULE_CURRENT = RULE_A2", "RULE_CURRENT = RULE_A1", "the current rule set is A1 instead of A2"),
    ("vocab.py", "STUDY_VERSION = \"m42.study.v1-amend2\"", "STUDY_VERSION = \"m42.study.v1-amend1\"", "the study version is not bumped for A2"),
]


def run_tests():
    env = dict(os.environ, GHOST_INTERNAL_SECRET="x", PYTHONDONTWRITEBYTECODE="1")
    r = subprocess.run([sys.executable, "-W", "ignore", "-m", "unittest", "-f"] + TESTS, cwd=ROOT, env=env, capture_output=True, text=True, timeout=900)
    return r.returncode


def main():
    base = run_tests()
    if base != 0:
        print("the unmutated tests do not pass; fix them first")
        return 2
    killed, survived, bad = [], [], []
    for rel, old, new, what in MUTANTS:
        path = os.path.join(HERE, rel)
        with open(path, "rb") as fh:
            orig = fh.read()
        text = orig.decode()
        if text.count(old) != 1:
            bad.append((rel, what, text.count(old)))
            continue
        try:
            with open(path, "wb") as fh:
                fh.write(text.replace(old, new).encode())
            rc = run_tests()
        finally:
            with open(path, "wb") as fh:
                fh.write(orig)
        (killed if rc != 0 else survived).append((rel, what))
        print("%-9s %s: %s" % ("KILLED" if rc != 0 else "SURVIVED", rel, what), flush=True)
    for rel, what, n in bad:
        print("BAD MUTANT (pattern found %d times): %s: %s" % (n, rel, what))
    print("\nmutants %d: killed %d, survived %d, bad %d" % (len(MUTANTS), len(killed), len(survived), len(bad)))
    return 0 if not survived and not bad else 1


if __name__ == "__main__":
    sys.exit(main())
