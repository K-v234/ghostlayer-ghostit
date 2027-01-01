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
TESTS = ["model_pipeline.gie.m42.test_stats", "model_pipeline.gie.m42.test_pairs", "model_pipeline.gie.m42.test_run"]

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
    ("fusion.py", "r[\"incidents_per_day\"] > V.QUEUE_BUDGET", "r[\"incidents_per_day\"] >= V.QUEUE_BUDGET", "queue budget boundary"),
    ("fusion.py", "r[\"incidents_per_day\"] > V.QUEUE_BUDGET", "r[\"incidents_per_day\"] > 1e9", "queue budget ignored"),
    ("fusion.py", "crit = {\"gain_at_least\": bool(diff[\"point\"] is not None and diff[\"point\"] >= V.MIN_GAIN),", "crit = {\"gain_at_least\": bool(diff[\"point\"] is not None and diff[\"point\"] > 0),", "minimum gain constant ignored"),
    ("fusion.py", "\"gain_interval_above_zero\": bool(diff[\"ci\"] is not None and diff[\"ci\"][0] > 0),", "\"gain_interval_above_zero\": True,", "gain interval not required"),
    ("fusion.py", "crit[\"recall_not_below_single\"] = bool(cp is not None and cp[1][\"runs_detected\"] >= single_recall)", "crit[\"recall_not_below_single\"] = bool(cp is not None and cp[1][\"runs_detected\"] > single_recall)", "equal recall rejected"),
    ("fusion.py", "crit[\"recall_not_below_single\"] = bool(cp is not None and cp[1][\"runs_detected\"] >= single_recall)", "crit[\"recall_not_below_single\"] = True", "recall not required"),
    ("fusion.py", "fam_ok &= cp[1][\"by_behaviour_detected\"].get(fam, 0) >= k", "fam_ok &= cp[1][\"by_behaviour_detected\"].get(fam, 0) > k", "equal family recall rejected"),
    ("fusion.py", "fam_ok &= cp[1][\"by_behaviour_detected\"].get(fam, 0) >= k", "fam_ok &= True", "family regression ignored"),
    ("fusion.py", "if best is None or r[\"runs_detected\"] > best[1][\"runs_detected\"]:", "if best is None or r[\"runs_detected\"] < best[1][\"runs_detected\"]:", "operating point picks the worst budget"),
    ("featurestudy.py", "if ci and ci[0] >= V.RHO_DEPENDENT:", "if ci and ci[0] >= 2.0:", "dependent feature pairs never flagged"),
    ("featurestudy.py", "keep = [j for j in range(X.shape[1]) if X[:, j].min() != X[:, j].max()]", "keep = [j for j in range(X.shape[1])]", "constant features are correlated"),
    ("scorers.py", "round(x, 9)", "round(x, 3)", "score digest rounding differs from research_eval"),
    ("scorers.py", "cal_s, fit_s, ev_s = cand.score_windows(cal), cand.score_windows(fit), cand.score_windows(ev)", "ev_s, fit_s, cal_s = cand.score_windows(ev), cand.score_windows(fit), cand.score_windows(cal)", "scoring order differs from research_eval"),
    ("run_m42.py", "eligible = [n for n in names if elig[n][\"eligible\"] and n not in dup]", "eligible = [n for n in names if elig[n][\"eligible\"] or n not in dup]", "ineligible or duplicate scorers enter pairs"),
    ("run_m42.py", "strongest = max(eligible, key=lambda n: elig[n][\"auroc\"]) if eligible else None", "strongest = min(eligible, key=lambda n: elig[n][\"auroc\"]) if eligible else None", "the weakest scorer is the comparison"),
    ("run_m42.py", "if p[\"label\"] == V.INDEPENDENT and strongest:", "if p[\"label\"] != V.DEPENDENT and strongest:", "inconclusive pairs are combined"),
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
