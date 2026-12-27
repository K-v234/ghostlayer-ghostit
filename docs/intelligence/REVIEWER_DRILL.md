# Hostile-reviewer drill (simulated, mechanics only)

`python3 -m model_pipeline.gie.reviewer_drill` simulates 200 incidents (half real attacks) judged by honest and hostile reviewers; a hostile reviewer marks every real attack `false_positive`. It runs `feedback.reviewed_labels` and counts accepted labels that are wrong.

| Scenario | Result |
|---|---|
| honest two reviewers | 0 wrong |
| one hostile reviewer alone | stopped (single reviewer quarantined) |
| hostile 80% share, one honest | stopped (share cap quarantines the dominant reviewer) |
| hostile 50% share, one honest | **NOT stopped: 50 real attacks labelled benign** |
| hostile 30% share, two honest | **NOT stopped: 30** |
| two colluding hostile, one honest | **NOT stopped: 60** |

**Finding.** The guards (single-reviewer rule from 10 labels, 60% share cap, self-contradiction quarantine, per-host cap) stop a lone or dominant hostile reviewer, not one who stays under the share cap or two who collude. A label that turns a real alert into "benign" is the dangerous direction.

**Proposed guard (not built, needs owner agreement because it changes review workflow):** a `false_positive` or `benign_admin_activity` verdict on an incident that raised an alert becomes a training label only after a SECOND, different reviewer confirms it (the same two-person idea as signed suppression), plus a random re-review sample of accepted benign labels per reviewer; disagreement above a set rate quarantines the reviewer. Until then, model training from reviewed labels must stay in shadow with a human reading the label audit.

Simulated verdicts only. This is not a measurement of real reviewers.

## Update: two-person rule built (migration 0019, `gcrf-cli incident-confirm`)
A benign verdict (`false_positive`, `benign_admin_activity`) now becomes a training label only if a DIFFERENT person has confirmed it (`gcrf/incident_verdicts.confirm`; nobody confirms their own; a new verdict on the incident clears earlier confirmations; each confirmation is audited). `feedback.reviewed_labels(require_benign_confirmation=True)` is the default and counts `unconfirmed_benign`. The suppression loop (`learn_proposals`) is unchanged.
Simulation after the change (same 200 incidents): hostile reviewer at 50% share with one honest: 0 attacks labelled benign (was 50); hostile at 30%: 0 (was 30). **Still NOT stopped: two colluding hostile reviewers who confirm each other (60 wrong).** That needs controls outside the code: named reviewers who are verified individuals, reviewer rotation, a random re-check of accepted benign labels by the owner, and shadow-only training. Cost: every benign label needs two people.
