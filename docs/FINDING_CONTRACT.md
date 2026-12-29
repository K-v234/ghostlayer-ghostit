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
