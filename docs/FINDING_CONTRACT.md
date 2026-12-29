# Finding contract (ghost.finding.v1)

Status: BUILT (module and tests), not wired into scoring, alerts or any service. Files: `detection/finding.py`, `detection/finding_adapters.py`, tests `detection/test_finding.py`.

One shape for every detector's output so that detections carry named evidence and detectors can be compared without mixing scores:

| Field | Meaning |
|---|---|
| detector, version | who produced it and which model/rule version |
| entity_type, entity_key | machine, process, user, flow, file_set or sequence, and its key (for a flow: `program -> destination network`) |
| window_start, window_end | seconds, event time |
| score, unit | a finite number in a declared unit: `benign_rarity_log10`, `rule_confidence_pct` or `raw_model_score`. Units are never added or mixed |
| confidence | None when the detector is not calibrated, otherwise 0 to 1. None is never turned into 0 |
| evidence | at least one named item (flow, tool, file_set, rule, deception, process, event, model_window) |
| context, limits, reason, flag | platform and quality flags; the detector's known weak spots; why; its own verdict at its own threshold (None if it has none) |

Rules: a detector that could not score emits no Finding (missing is not zero); a Finding without named evidence is refused; `corroboration()` reports the detectors that agree and the maximum per unit but never a sum; `count_incidents()` merges flagged windows of one entity and detector that are at most 60 s apart.

Adapters (read-only, nothing calls them in the live path): rule `Detection` objects, SNN shadow log lines, the flow scorer's largest part.

Not done: carrying the finding in the alert payload (a change to the alert contract, to be explained and agreed first), a decision layer that uses per-family measured precision, and feeding live detectors through the adapters. Proof (lab): after review, a flow shadow log on the VM showing named evidence per alert and incidents per day.

## Sensor health (M2)

`detection/sensor_health.py` watches each machine's telemetry stream and emits Findings (units `silence_seconds`, `rate_ratio`, `loss_fraction`; evidence kind `sensor`):

- silence: no batch for longer than max(120 s, 8 times the host's usual gap) once at least 20 batches have been seen;
- rate collapse: the last 5 minutes average under 20% of the host's usual events per minute (needs 30 baseline minutes; empty minutes count as zero events);
- loss: the agent reports dropping more than 1% of events over 5 minutes (at least 200 events).

A quiet host is not a clean host: silence is a finding, never a zero score. Hosts marked in maintenance are skipped. This is separate from `control/liveness.py`, which only watches the command-channel check-in. Thresholds are defaults, not measured on a fleet. Not wired into the live path and sends nothing. Proof (lab): replay the VM's ClickHouse batch times, stop the agent for 10 minutes, and show a silence Finding for `vm-test` within the limit and no finding on the steady stretch; the 8 hour Windows baseline already records the steady stretch.

## Baseline guard (M3)

`detection/baseline_guard.py`: probation, a frozen anchor, capped refresh and drift against the anchor (unit `baseline_shift_z`, evidence kind `baseline`).

- A machine is `probation` until it has at least 240 accepted windows over at least 6 hours; until then nothing is judged and no baseline exists.
- Windows any detector flagged are refused and never enter the baseline. A feature that was not observed is skipped, never counted as 0.
- The working baseline can be refreshed, but each refresh moves a feature's median at most 0.25 spreads; `drift()` compares the working baseline with the anchor, which only `reset_anchor(machine, approver)` can change (it needs a named approver and restarts probation). Many small nudges therefore still show up as a finding.
- Tests include a slow-poisoning case: a never-flagged shift of 20 spreads is reported after several capped refreshes, not instantly; two mutations (accepting flagged windows, removing the cap) make tests fail.

Not done: wiring into the live scorers, choosing the production window counts from the baseline captures (the numbers above are defaults), and a lab proof on real captures (Windows 8 h baseline then the dev capture, replayed through the guard). It extends, and does not replace, `model_pipeline/gie/poison_drill.py`.

## Deception hit to evidence (M4)

`detection/deception_story.py`:

- `hit_to_finding(hit, events)` turns a canary or decoy hit event (shape from `deception/canary/alerts.py`) into a Finding. Evidence is the named decoy (id, token type, method, actor, probe details) followed by the other events the sensors really saw for the same actor on the same machine within 300 s, nearest first (at most 25). A hit with nothing around it says `0 related`; nothing is invented. A hit by a known benign actor is still reported and marked `known_benign_actor`.
- `coverage(inventory, hits, exercised)` lists decoys never touched and never exercised by a drill (`never_exercised`), so a decoy nobody has shown to work is visible.
- `false_triggers(hits, benign_actors)` counts hits from known benign actors (scanners, backup, admins); the rate is None, not 0, when there were no hits.

Not done: calling these from the live alert path, the list of benign actors per customer (an owner input), and a lab proof: trigger each decoy once from the lab network and show coverage 100% with a named actor in every Finding. Two mutations (ignoring the window, dropping the nearest-first sort) fail tests.

## Story builder (M5)

`detection/story.py`: findings of different detectors for one machine become an ordered story. Every link says how it is known:

- OBSERVED: an event of one step has the parent pid (non-zero) of an event of an earlier step (`spawned`).
- INFERRED: two steps name the same flow, tool, actor or decoy (`same_name`), or one starts within 120 s of another ending (`followed_within`). The text form says "may be related" and gives the basis. Links carry no confidence number, because none is calibrated.
- BLIND SPOTS: sensor-health findings (silence, rate collapse, reported loss) overlapping the story are listed, and the story always states that events the sensors never delivered cannot appear in it.

Mutations (labelling inferred links as observed, accepting pid 0) fail tests. Not done: calling it from the live alert path or the dashboard, richer link rules (file lineage, user), and a lab proof: build the story for the dev capture's attack scenarios and check, by hand, that every OBSERVED link is true and every scenario's steps are present.

## Named evidence on alerts (additive, off by default)

`detection/alert_evidence.py` plus a three-line hook in `AlertPublisher.publish`. A caller may hand findings over as `alert["_findings"]`; the publisher always removes that key, and only when `GHOST_ALERT_EVIDENCE=1` adds `alert["evidence"]` (detector, kind, name, up to 5 event ids per item; at most 10 items and 4096 bytes; the overflow is counted in `evidence_truncated`, an invalid finding in `evidence_skipped`). Nothing is removed or renamed; with the switch off an alert is byte-identical to today's (tested); old alerts stay valid; alerts are stored whole in `alerts.raw_json` so no migration is needed. The publisher imports the module optionally because the file is also mounted alone into the canary, honeypot and ransom containers. No detector hands findings over yet, so even with the switch on nothing changes until one does. Rollback: switch off, or revert the merge.
