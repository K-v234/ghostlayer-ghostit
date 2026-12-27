# Learning loop: where it was broken and what this change fixes (27 Dec 2026)

Read from the code, not from notes. The loop the product claims is: detect, respond, a person gives a verdict, the system learns, the effect is measured.

| # | Gap (before) | Status |
|---|---|---|
| B1 | The feature log (`GHOST_FV_LOG`) is written only for windows that did NOT alert (AI-04). The windows a person reviews were never recorded, so a "false positive" verdict could never become a benign example. | Fixed by the opt-in review log (`detection/behavioral/review_log.py`, `GHOST_REVIEW_LOG`). Not enabled anywhere. |
| B2 | Feature-log lines carry no tenant, machine or entity, so nothing could be joined to an incident. | Review-log lines carry tenant, machine and entity (versioned record + `alerted`, `score`, `window_key`). |
| B3 | Alerts carry no reference to their window. | Join by tenant + entity + alert time (`model_pipeline/gie/review_join.py`); alerts come from `gcrf.gie_feedback.alerts()` (read-only). No alert format change. |
| B4 | Verdicts act on RULES (suppression proposals), never on the model; `learn.py` uses incidents only as time windows to exclude; `gie_feedback` was a read-only report with nothing to build from. | The join produces `{incident_id: [FeatureRecord]}`, the exact input `feedback.to_dataset_rows` was written for. Training from those rows is still a separate, human-gated step. |
| B5 | `learn_measure` measures suppression (incidents per day before and after), not detection quality. | OPEN. Needs real verdicts first. |

Guards kept: AI-04 is unchanged (an alerted window is still never learned from automatically, tested); no scoring, threshold, model or alert change; a window with no tenant is never matched; a window is used for one incident only; an alert with no logged window gives no row (no value is ever invented); reviewed-label rules (reviewer and evidence required, per-host and per-reviewer caps, quarantine) still decide which verdicts count.

Not done and not claimed: nothing is deployed; no real verdict has been joined; no improvement from learning has been measured. Turning it on needs a detection redeploy with `GHOST_REVIEW_LOG` set (owner decision). The log holds feature numbers plus entity id (program name and uid), tenant and machine, bounded at `GHOST_REVIEW_LOG_MAX_MB` (default 50) with one rotation; add it to the data catalog and retention review before enabling. Fake verdicts cannot be pushed through to training rows to "demonstrate" the loop: the dataset rules reject synthetic samples with analyst labels by design.

## Poisoning drill (offline, synthetic, mechanics only)
`python3 -m model_pipeline.gie.poison_drill` mixes attacker-like windows into the "benign" training set and measures lost detection (seed 7, n=2000, threshold at the 99th percentile of clean benign):
with 10% poison the z-score baselines lost 0.32 and 0.43 of recall and the isolation forest 0.18; with 20% poison, 0.49, 0.54 and 0.28. Same attack pattern in poison and test, which is what a patient attacker repeats.
Meaning: any path that lets attacker activity into the benign training set is a real risk, which is why AI-04 (alerted windows never learned from), the 2-reviewer rule and reviewer quarantine exist.
It does NOT measure real-world resistance, and it does not test those guards; it shows why they are needed. Testing the guards against a simulated hostile reviewer is the next drill.
