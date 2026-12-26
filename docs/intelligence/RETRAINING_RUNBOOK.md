# Retraining runbook (controlled)

1. Trigger (`feedback.retrain_trigger`): schedule, enough new reviewed labels, or drift flag. Needs the owner's policy (min gap etc.); missing numbers mean no trigger. A trigger only builds a CANDIDATE.
2. Labels: `feedback.reviewed_labels` per tenant. Only reviewed verdicts with reviewer and evidence; uncertain/duplicate ignored; duplicates removed; per-host cap; single or dominant reviewers quarantined; other tenants never mixed in.
3. Dataset with manifest; no synthetic or model-predicted labels as truth (`dataset.py` refuses them; `signing_guard` refuses non-real data).
4. Benchmark on a holdout split by scenario run; report with confidence intervals.
5. Candidate into the registry, shadow, gate against the owner's release policy, signed approval, activate. Rollback is one command path in `lifecycle.Registry.rollback`.
6. Never on customer data without a recorded agreement; never from a live endpoint's raw events outside its tenant.
