# M4.2 amendment A1: saturated co-alert rows (POST-HOC)

**Status: a post-hoc methodological amendment. It is NOT an originally pre-registered rule.** It was adopted after the first owner-run Linux replay of study version `m42.study.v1` showed that some co-alert rows carry no information about independence. The owner approved it on 1 Jan 2027. The original rules, the original run outputs and the original classifications are preserved and reported beside the amended ones.

## What happened (MEASURED, from the owner-run Linux replay, host `vm-test`)

- Study version `m42.study.v1`, code `24c29a3ce977`, run digest `f6076121d3b92136`, reproduced by a second run (`reproducible: true`). Output files `m42_lin_run1.json` sha256 `f77db3f956d5c467e2140fa86ee374d62a06d51aee6d0ca00beea56bff37d4a2` and `m42_lin_run1.txt` sha256 `6afc93d9a6853069af19ace6dc931d213244224ee80000589f47df3caff2213d`. These files are not modified by this amendment.
- The read-only check of that file (owner-approved) found that `e1_mahalanobis_v5` and `e3_mahalanobis` flag all 230 of the 230 benign evaluation windows at every budget (20, 50, 100 and 200 per day), and `e1_robust_covariance_v5` flags 154, 188, 230 and 230 of 230 at the four budgets. When one scorer flags every benign window, the co-alert count equals the other scorer's alert count, the expected count is the same number, and the ratio is 1.0 with interval [1.0, 1.0] by construction. The row says nothing about independence.
- Of 112 pair-budget rows (28 pairs x 4 budgets), 62 were saturated. Seven pairs were labelled INDEPENDENT; for six of them every defined ratio row was saturated.

## The amendment (two rules, nothing else changed)

1. A pair-budget row is `UNINFORMATIVE` if either scorer flags at least 95% of the benign evaluation windows at that budget (`max(alerts_A, alerts_B) >= 0.95 x scored benign windows`, exact rational comparison, so 19 of 20 is saturated and 218 of 230 is not).
2. A pair is `INDEPENDENT` only if at least one defined, non-saturated row exists and every defined, non-saturated row is `INDEPENDENT` under the unchanged criteria (|rho| upper bound below 0.30, ratio interval containing 1 with upper bound below 2). `UNINFORMATIVE` rows never contribute.

Unchanged: the eligibility rule, calibration, thresholds, scorers, |rho| and DEPENDENT rules, the seed protocol and the combination gate. A pair that is DEPENDENT by |rho| stays DEPENDENT.

## What the code now reports

- Study version `m42.study.v1-amend1`. A run of the amended code is not comparable with a run of `m42.study.v1` (`--compare` reports `reproducible: false` with `same_study_version: false`, exit 4; it does not refuse to read the files), and its digest differs.
- `amendment` (id `M4.2-A1`, the POST-HOC status and both rules), constant `SATURATION_SHARE = 0.95`.
- `flagged_benign`: for every scored scorer and every budget, the benign windows flagged, the total, the fraction and whether it is saturated.
- Per pair: `label` (amended), `label_original` (the unamended rule, computed alongside), `label_changed_by_amendment`. Per row: `label`, `label_original`, `saturated`, `fraction_a`, `fraction_b` and the counts.
- Top level `amendment_changes`: every pair whose label the amendment changed.
- The text report states the POST-HOC status in its header and prints both labels wherever they differ.

## Original and amended classifications of the seven Linux pairs

Applied to the RECORDED rows of the first Linux run by the amended code (regression test `RecordedLinuxRun1` in `test_stats.py`). This is a code-derived application of the rule to recorded counts; a replay of the amended code has not been run and has not been approved.

| Pair | Original (`m42.study.v1`) | Amended (A1) | Why |
|---|---|---|---|
| e1_mahalanobis_v5 x e1_ewma_mahalanobis_v5 | INDEPENDENT | INCONCLUSIVE | defined rows 100 and 200 per day are saturated (e1_mahalanobis_v5 flags 230/230) |
| e1_mahalanobis_v5 x e3_ewma_mahalanobis | INDEPENDENT | INCONCLUSIVE | defined rows 50, 100 and 200 are saturated (230/230) |
| e1_robust_covariance_v5 x e1_ewma_mahalanobis_v5 | INDEPENDENT | INCONCLUSIVE | defined rows 100 and 200 are saturated (e1_robust_covariance_v5 flags 230/230); rows at 20 and 50 are undefined |
| e1_robust_covariance_v5 x e3_ewma_mahalanobis | INDEPENDENT | INCONCLUSIVE | defined rows 100 and 200 are saturated; rows at 20 and 50 are undefined |
| e1_ewma_mahalanobis_v5 x e3_mahalanobis | INDEPENDENT | INCONCLUSIVE | defined rows 100 and 200 are saturated (e3_mahalanobis flags 230/230) |
| e3_mahalanobis x e3_ewma_mahalanobis | INDEPENDENT | INCONCLUSIVE | defined rows 50, 100 and 200 are saturated (230/230) |
| e3_ewma_mahalanobis x e3_snn_mean_of_10_seeds | INDEPENDENT | INDEPENDENT | its defined row at 200 per day (11 observed, 11.55 expected, ratio 0.953, interval [0.614, 1.306]) is not saturated (16/230 and 166/230 flagged) |

The five pairs that were DEPENDENT and the 16 that were INCONCLUSIVE keep their labels (DEPENDENT rests on |rho| lower bounds of 0.765 or more, which saturation does not touch).

## Limits of this amendment

- It makes the study more conservative; it does not show that the six pairs are dependent. Their |rho| intervals are low (upper bounds 0.19 to 0.22), but the scorers behind them do not hold their calibration budget on the evaluation capture, so the flag-based test has no information for them.
- The Linux combination outcome (no combination supported) did not depend on these labels: every gate failed on the gain criterion.
- `e3_snn_mean_of_10_seeds` flags 115 to 166 of 230 benign windows (50% to 72%), below the 95% cut-off, so its rows are not marked saturated even though they are high. This is reported in `flagged_benign`.
- Windows had no eligible pairs, so it is unaffected.
- Pairs that are DEPENDENT by |rho| keep that label whatever their rows show. For example `e1_mahalanobis_v5 x e3_mahalanobis` (|rho| lower bound 0.986) has every row saturated, so every row is UNINFORMATIVE, yet the pair is DEPENDENT because the |rho| lower bound is at least 0.70; the pair label rests on score correlation, not on the co-alert rows, and `label_changed_by_amendment` is false for it.
- Nothing here changes any scorer, threshold, calibration, model or frozen file, and no score is promoted.

## Superseded in part by amendment A2

A technical review of A1 found that the 95% cut-off still leaves rows whose ratio test cannot show dependence (either scorer flagging more than half of the benign windows), so the one pair that A1 kept INDEPENDENT rests on a row with no power. Amendment A2 (`AMENDMENT_A2_RATIO_POWER.md`, study version `m42.study.v1-amend2`) adds that rule. A1 is preserved unchanged: its rule is still applied, and its labels are reported separately as `label_a1`. The A1 study version `m42.study.v1-amend1` (commit `047bb24`) was never replayed.
