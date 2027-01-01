"""Pre-registered constants (owner-approved 1 Jan 2027, spec section 4 and decision D-1). Fixed before the first run; never tuned on results."""
from __future__ import annotations

SCHEMA = "ghost.m42.v1"
STUDY_VERSION = "m42.study.v1"

SEED = 20270101
RESAMPLES = 1000
BUDGETS = (20.0, 50.0, 100.0, 200.0)
SPLIT = "blocks"

RHO_DEPENDENT = 0.70        # DEPENDENT if the LOWER bound of |rho| is at least this
RHO_INDEPENDENT = 0.30      # INDEPENDENT needs the UPPER bound of |rho| below this
RATIO_DEPENDENT = 2.0       # DEPENDENT if the co-alert ratio is defined and its lower bound is at least this
RATIO_INDEPENDENT_UPPER = 2.0   # INDEPENDENT needs the ratio interval to contain 1 AND its upper bound below this
MIN_EXPECTED = 5.0          # expected co-alert windows below this: the ratio is UNDEFINED (no finite ratio is manufactured)
MAX_UNDEFINED_SHARE = 0.05  # more than this share of unusable resamples: the interval is UNDEFINED
MIN_SUPPORT = 20            # windows needed for an exact-relation test
RATIO_TOL = 1e-9
SUSPICIOUS_AUROC = 0.999    # window-level AUROC at or above this is reported as suspected label leakage and excluded
AUROC_ELIGIBLE_LOWER = 0.5  # a scorer enters a pair only if its run-bootstrap AUROC lower bound is above this
MIN_GAIN = 0.03             # combination gate: AUROC gain, with the paired run-bootstrap interval entirely above 0
PAGE_BUDGET = 0.2           # D-C page-grade false incidents per endpoint-day (reported)
QUEUE_BUDGET = 2.0          # D-C review-queue incidents per endpoint-day (gate)
WINDOW_S = 15.0

# Scorers with a seed enter the pair study with ONE pre-registered seed; the other seeds are reported only in a seed-sensitivity table (no extra pairs).
FOREST_SEED = 42
SNN_SEED = 7
SNN_SEEDS_SENSITIVITY = (7, 11, 13)

INDEPENDENT, DEPENDENT, INCONCLUSIVE = "INDEPENDENT", "DEPENDENT", "INCONCLUSIVE"

DEFINITIONS = {
    "unit_of_resampling": "whole benign periods and whole attack runs, key (run_id, p_start), as in research_eval",
    "rho_scope": "benign evaluation windows only",
    "co_alert": "both scorers strictly above their own calibration threshold in the same window",
    "ratio": "observed co-alert windows / (alerts_A * alerts_B / scored benign windows)",
    "combination_score": "min over scorers of the calibration-ECDF of the window's neighbourhood maximum (same, previous or next consecutive window); no score is summed",
}
