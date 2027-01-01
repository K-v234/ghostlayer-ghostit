"""Pre-registered constants (owner-approved 1 Jan 2027, spec section 4 and decision D-1). Fixed before the first run; never tuned on results."""
from __future__ import annotations

SCHEMA = "ghost.m42.v1"
STUDY_VERSION = "m42.study.v1-amend1"     # v1 + the post-hoc saturation amendment below; outputs of "m42.study.v1" are preserved unchanged and are not comparable

SEED = 20270101
RESAMPLES = 1000
BUDGETS = (20.0, 50.0, 100.0, 200.0)
SPLIT = "blocks"

RHO_DEPENDENT = 0.70        # DEPENDENT if the LOWER bound of |rho| is at least this
RHO_INDEPENDENT = 0.30      # INDEPENDENT needs the UPPER bound of |rho| below this
RATIO_DEPENDENT = 2.0       # DEPENDENT if the co-alert ratio is defined and its lower bound is at least this
RATIO_INDEPENDENT_UPPER = 2.0   # INDEPENDENT needs the ratio interval to contain 1 AND its upper bound below this
MIN_EXPECTED = 5.0          # expected co-alert windows below this: the ratio is UNDEFINED (no finite ratio is manufactured)
SATURATION_SHARE = 0.95     # POST-HOC AMENDMENT (see AMENDMENT): a budget row where either scorer flags at least this share of benign windows is UNINFORMATIVE
MAX_UNDEFINED_SHARE = 0.05  # more than this share of unusable resamples: the interval is UNDEFINED
MIN_SUPPORT = 20            # windows needed for an exact-relation test
RATIO_TOL = 1e-9
SUSPICIOUS_AUROC = 0.999    # window-level AUROC at or above this is reported as suspected label leakage and excluded
AUROC_ELIGIBLE_LOWER = 0.5  # a scorer enters a pair only if its run-bootstrap AUROC lower bound is above this
MIN_GAIN = 0.03             # combination gate: AUROC gain, with the paired run-bootstrap interval entirely above 0
PAGE_BUDGET = 0.2           # D-C page-grade false incidents per endpoint-day (reported)
QUEUE_BUDGET = 2.0          # D-C review-queue incidents per endpoint-day (gate)
WINDOW_S = 15.0

# Seeded scorers: EVERY seed of the recorded runs is evaluated (forest seeds as in E2, SNN seeds as in E3); nothing is selected. A seeded scorer enters the pair study as ONE
# member: the per-window mean over all its seeds (a pre-registered ensemble, as M4.1d used for the SNN control). Each seed is reported in a table and each seed is
# substituted into every INDEPENDENT pair as a stability check.
FOREST_SEEDS = (42, 1, 2, 3, 4)
SNN_SEEDS = (7, 11, 13, 17, 19, 23, 29, 31, 37, 41)

INDEPENDENT, DEPENDENT, INCONCLUSIVE = "INDEPENDENT", "DEPENDENT", "INCONCLUSIVE"
UNINFORMATIVE = "UNINFORMATIVE"

AMENDMENT = {
    "id": "M4.2-A1",
    "status": "POST-HOC METHODOLOGICAL AMENDMENT, not an originally pre-registered rule. Adopted after the first owner-run Linux replay of study version m42.study.v1 showed saturated co-alert rows; approved by the owner on 1 Jan 2027",
    "original_study_version": "m42.study.v1",
    "rule_1": "a pair-budget row is UNINFORMATIVE if either scorer flags at least 95% of the benign evaluation windows at that budget (the co-alert ratio is then 1 by construction)",
    "rule_2": "a pair is INDEPENDENT only if at least one defined, non-saturated row exists and every defined, non-saturated row is INDEPENDENT under the unchanged criteria; UNINFORMATIVE rows never contribute",
    "unchanged": "the eligibility rule, thresholds, calibration, scorers, |rho| rules, DEPENDENT rules and the combination gate are not changed; the original labels are computed alongside and reported as label_original",
}

DEFINITIONS = {
    "unit_of_resampling": "whole benign periods and whole attack runs, key (run_id, p_start), as in research_eval",
    "rho_scope": "benign evaluation windows only",
    "saturation": "a budget row is UNINFORMATIVE when max(alerts_A, alerts_B) >= SATURATION_SHARE x scored benign windows (exact rational comparison); reported with the flagged count and fraction of every scorer at every budget",
    "co_alert": "both scorers strictly above their own calibration threshold in the same window",
    "ratio": "observed co-alert windows / (alerts_A * alerts_B / scored benign windows)",
    "seed_ensemble": "per-window mean over ALL seeds of a seeded scorer (NaN if any seed is NaN for that window); built only if every seed ran",
    "matched_levels": "the combination and the strongest single scorer are compared at the two D-C limits (page-grade and review queue) with the same calibration-only threshold rule at each; the evaluation-side matched single is a descriptive sensitivity only",
    "combination_score": "min over scorers of the calibration-ECDF of the window's neighbourhood maximum (same, previous or next consecutive window); no score is summed",
}
