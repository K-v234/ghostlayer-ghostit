# Ghost IT governed learning design (PROPOSED, design only; implementation deferred)

Status: DRAFT. Nothing here trains, updates or promotes anything. Existing governance: `docs/intelligence/MODEL_GOVERNANCE.md`, `docs/runbooks/gie-shadow-live.md`, `docs/intelligence/RETRAINING_RUNBOOK.md`.

## Principles
No uncontrolled online learning. Models never send commands. No training on customer data. Model predictions are never labels. Fake or self-confirmed verdicts never enter training rows. The SNN stays shadow-only.

## Lifecycle (existing states)
candidate, shadow, approved, active, retired or rejected. Activation fails closed unless artifact hash matches the manifest, signature is valid, and model_version matches. Rollback re-verifies the last known-good artifact and signs it under a higher version. CI uses throwaway keys; the release signing key is off the platform VM and differs from the command-signing key.

## Proposed learning loop (each step needs an approval gate)
1. Label intake: human verdicts from a named reviewer; a second independent reviewer for a sample (blocker B1). About 30 real verdicts are needed before any claim (B2).
2. Dataset freeze with hashes; splits fixed before training; final test capture never used for tuning; Windows test scenarios untouched.
3. Candidate training offline; compare to the strongest baseline on a held-out split.
4. Shadow run; measure against the promotion rule (+0.03 AUROC, equal or better recall at the FP budget, no unacceptable regression).
5. Independent unseen-variant validation on at least three machines including Windows.
6. Owner approval to promote. Default is no.

## Poisoning and drift
Poison drill and reviewer drill harnesses exist (`model_pipeline/gie/poison_drill.py`, `reviewer_drill.py`). Any learning step must keep them passing. Baseline guard (`detection/baseline_guard.py`) stays in the path.

## Failure modes
Label leakage from model output; overfitting to one physical machine; learning during an attack window; feedback loops from auto-suppression. Each needs a named test before implementation.

## Status
Governance BUILT and TESTED. Learning loop PROPOSED. Federated learning BUILT (`federated/`, `fl/`), no measured benefit recorded, not claimable.
