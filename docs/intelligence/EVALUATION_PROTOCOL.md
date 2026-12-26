# Evaluation protocol (GIE-04)

Command: `python3 -m model_pipeline.gie.bench run --dataset DIR --out OUT [--seed 7] [--holdout-families a,b] [--target-fpr 0.01]` (no network).

1. The dataset is verified (manifest hash, rows hash, counts). Rows are re-parsed with the label policy.
2. Split: the unit is a scenario RUN (one host, contiguous windows), dealt out by hash rank inside each (family, label) so every family with 3+ runs reaches each split. Families named in `--holdout-families` go entirely to the final holdout: never used for fitting, thresholds or selection. `assert_no_leakage` fails the run if a run sits in two splits or a holdout family is in a fitted split.
3. Task: anomaly detection. Fit on BENIGN training windows only. The alert threshold is the (1 - target FPR) quantile of benign VALIDATION scores (a fixed rule, no tuning on test). Supervised classification is a separate task and needs independent labels; none exists yet.
4. Candidates on identical splits: `always_benign` (floor), `robust_zscore` (median/MAD per observed column), `isolation_forest` (columns observed in under half the training windows are dropped, not zero-filled). Every new candidate must be compared with these.
5. Reported: precision, recall with a Wilson 95% interval, F1, PR-AUC, false positives per endpoint-day (benign windows x 15 s), alerts, misses by attack family, results by platform and by benign workload, detection latency per run (first malicious window to first flagged window), p50/p95/p99 inference latency (one window at a time), CPU seconds and peak RSS, on test and on holdout.
6. The report (JSON and Markdown) records the dataset manifest hash, schema id, split seed, commit, Python/numpy/scikit-learn versions and a hash per model. Two runs with the same inputs give identical metrics (tested).
7. Claims: `claims_allowed` is true only when the manifest allows it AND every benign/malicious label is trusted. Otherwise the report says MECHANICS ONLY. A candidate is never "better" on training metrics, on synthetic data, or on a single aggregate.

Limits today: only synthetic data exists, so the numbers in any report produced now describe the generator, not detection. Capacity cohorts (5 to 500 endpoints), GPU/LLM cost and cost per 1,000 endpoint-hours are not measured. Regression for GIE-001 and missing-feature behaviour lives in `model_pipeline/test_gie001_repro.py` and `detection/behavioral/test_feature_record.py`.
