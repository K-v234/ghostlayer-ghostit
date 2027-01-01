# M4.2 amendment A2: co-alert rows that cannot show dependence (POST-HOC)

**Status: a post-hoc methodological amendment. It is NOT an originally pre-registered rule.** It is the second such amendment. It was adopted after a technical review of amendment A1 (1 Jan 2027) and approved by the owner. Original rules (v1), A1 and the original run outputs are preserved; v1, A1 and A2 labels are computed side by side and reported separately (`label_original`, `label_a1`, `label`). No historical result is overwritten.

## Why (CODE-DERIVED, with recorded counts)

For one budget row, with `n` benign windows, alert counts `A` and `B`, observed co-alerts `obs` and `expected = A x B / n`: `obs <= min(A, B)`, so the ratio `obs / expected <= n / max(A, B)`. Call this bound `max_attainable_ratio`.

- The DEPENDENT bound on the ratio is a lower interval bound of at least 2. It cannot be reached when `n / max(A, B) < 2`, i.e. when either scorer flags more than half of the benign windows.
- The INDEPENDENT condition ("interval contains 1 and its upper bound is below 2") is then met almost automatically. A ratio interval below 2 is no evidence of independence when 2 was never reachable.
- A1 handled the extreme case (at least 95% flagged, ratio 1.0 by construction). A2 handles the whole range.

The one pair A1 kept INDEPENDENT, `e3_ewma_mahalanobis x e3_snn_mean_of_10_seeds`, has its only defined row at 200 per day, where the SNN ensemble flags 166 of 230 benign windows (72%): `max_attainable_ratio = 230/166 = 1.386`. That row could not have shown dependence, so the ratio evidence carries no weight.

## The amendment

1. `max_attainable_ratio = n / max(alerts_A, alerts_B)`, computed as an exact fraction (reported as `max_attainable_ratio_exact` with the float beside it). It is undefined when neither scorer alerts.
2. A row's co-alert evidence is `UNINFORMATIVE` whenever `max_attainable_ratio < 2` (exact comparison; exactly 2 is informative). Equivalent to "either scorer flags more than 50% of benign windows". The bound 2 is the existing `RATIO_DEPENDENT` constant (`INFORMATIVE_MAX_RATIO = RATIO_DEPENDENT`); no new number was chosen.
3. A1 is kept: a row flagged at 95% or more is UNINFORMATIVE with reason `saturated` (reported first); the new reason is `low_power`.
4. A pair is `INDEPENDENT` only if it has at least one informative, defined row and every informative, defined row is INDEPENDENT (so informative co-alert evidence is required in addition to the unchanged |rho| and co-alert independence criteria). A pair DEPENDENT by |rho| stays DEPENDENT.

Unchanged: eligibility, calibration, thresholds, scorers, |rho| and DEPENDENT rules, seed protocol and the combination gate. Nothing is tuned on results: the rule follows from the algebra above and reuses an existing constant.

## Original, A1 and A2 classifications of the seven Linux pairs

Rule sets applied to the RECORDED rows of the first Linux run (`m42.study.v1`, host `vm-test`, run digest `f6076121d3b92136`) by the regression tests `RecordedLinuxRun1` and `RecordedLinuxRun1ThreeWay`. The table is code-derived from the recorded rows. The A2 implementation (`m42.study.v1-amend2`, commit `51013005088e5af7c59bdf4e92d438ec56c216a9`) was then replayed twice on Windows and Linux using the approved existing caches. Both platforms produced reproducible, byte-identical outputs, and the replay reproduced these counts (Linux 7, 1 and 0 INDEPENDENT pairs for v1, A1 and A2). See the M4.2 closure report and PR #287 replay results. `m42.study.v1-amend1` (A1 only, commit `047bb24`) was never replayed by itself; its labels appear in the A2 replay as `label_a1`.

| Pair | Original (v1) | A1 | A2 (current) | Why under A2 |
|---|---|---|---|---|
| e1_mahalanobis_v5 x e1_ewma_mahalanobis_v5 | INDEPENDENT | INCONCLUSIVE | INCONCLUSIVE | defined rows saturated (`saturated`) |
| e1_mahalanobis_v5 x e3_ewma_mahalanobis | INDEPENDENT | INCONCLUSIVE | INCONCLUSIVE | defined rows saturated |
| e1_robust_covariance_v5 x e1_ewma_mahalanobis_v5 | INDEPENDENT | INCONCLUSIVE | INCONCLUSIVE | defined rows saturated |
| e1_robust_covariance_v5 x e3_ewma_mahalanobis | INDEPENDENT | INCONCLUSIVE | INCONCLUSIVE | defined rows saturated |
| e1_ewma_mahalanobis_v5 x e3_mahalanobis | INDEPENDENT | INCONCLUSIVE | INCONCLUSIVE | defined rows saturated |
| e3_mahalanobis x e3_ewma_mahalanobis | INDEPENDENT | INCONCLUSIVE | INCONCLUSIVE | defined rows saturated |
| e3_ewma_mahalanobis x e3_snn_mean_of_10_seeds | INDEPENDENT | INDEPENDENT | INCONCLUSIVE | its only defined row (200/day, ratio 0.953 [0.614, 1.306]) is `low_power`: max attainable ratio 230/166 = 1.386 |

Count of INDEPENDENT pairs on Linux: **7 (v1), 1 (A1), 0 (A2)**.

For the seventh pair's rows: 20/day 4 and 115 of 230 flagged (max attainable ratio exactly 2, informative, but the expected count is 2.0 so the ratio is undefined); 50/day 12 and 139 (1.655); 100/day 14 and 150 (1.533); 200/day 16 and 166 (1.386). Its |rho| interval is [0.002, 0.158] and it stayed INDEPENDENT or INCONCLUSIVE under all 10 single-seed substitutions. That is evidence that the scores are not strongly correlated; it is no longer supported by co-alert evidence.

The other 21 pairs keep their labels by construction: A2 only turns rows UNINFORMATIVE, which can remove INDEPENDENT labels but never creates INDEPENDENT or DEPENDENT ones, and the 5 DEPENDENT pairs are DEPENDENT by |rho| lower bounds of 0.765 or more. Windows had no eligible pairs and is unaffected. The Linux "no combination supported" outcome did not depend on these labels.

## What the code reports (additive fields)

- Per row: `max_attainable_ratio`, `max_attainable_ratio_exact`, `uninformative_reason` (`saturated`, `low_power` or none), `label` (A2), `label_a1`, `label_original`, `calibration_alerts_per_day_a` and `_b` (the alert rate the calibration windows gave at that budget), plus the A1 fields.
- Per pair: `label`, `label_a1`, `label_original`, `label_changed_by_amendment` (v1 versus current), `label_changed_by_a2` (A1 versus current), `non_finite_benign` (benign windows with a non-finite score, per scorer).
- `flagged_benign`: per scorer and budget the flagged count, benign windows, fraction, `saturated` (A1), `majority_flagged` (more than half), `calibration_alerts_per_day`, `non_finite`, `scored`, `fraction_of_scored` and `saturated_on_scored`. The rules use all benign windows as the denominator (unchanged); non-finite scores are never flagged. The scored-window view is descriptive only.
- `amendments` (A1 and A2 records), `amendment_changes` (each pair whose label differs between v1, A1 and A2), `DIGEST_KEYS` (the parts covered by the run digest, including `flagged_benign`).
- Study version `m42.study.v1-amend2`; `--compare` of any earlier version against it reports `reproducible: false` (`same_study_version: false`, exit 4).

## Limits

- This is the second post-hoc change made after seeing results. Both amendments only make the study more conservative, and A2 follows from algebra and an existing constant rather than from tuning, and the A2 implementation was replayed twice on Windows and Linux with reproducible, byte-identical outputs (see the M4.2 closure report and PR #287 replay results). The Linux independence result remains a conservative, post-hoc reading, not a pre-registered one, and the 27 historical scorer digests remain NOT VERIFIED.
- Low-power rows can still be DEPENDENT by |rho|; the pair rule above keeps that.
- The amendments change labelling, not the cause: several scorers do not hold their calibration budget on the evaluation capture (for example `e1_mahalanobis_v5` flags every benign window at a 20 per day budget). Why thresholds fail to transfer has not been investigated.
- A pair DEPENDENT by |rho| can have every row UNINFORMATIVE (its pair label rests on the |rho| lower bound).
- Nothing here changes any scorer, threshold, calibration, model or frozen file, and no score is promoted.
