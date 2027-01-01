# Ghost IT investigation architecture (PROPOSED, design only)

Status: DRAFT. Builds on `docs/FINDING_CONTRACT.md` (ghost.finding.v1, BUILT, not wired). No code in this document's PR.

## Responsibility
Turn detector Findings into an evidence graph an analyst can read and challenge, without raising confidence by counting weak signals.

## Inputs and outputs
Inputs: Findings (named evidence, own score unit), sensor-health Findings, deception hits, canonical events (Event Contract v1). Output: an investigation record per entity and time window.

## Graph rules
Every node and edge carries one of OBSERVED (an event exists; event_uuid cited), INFERRED (derived by a stated rule; rule and inputs cited), UNKNOWN (telemetry absent or unsupported; the absence state from the contract is cited). UNKNOWN is shown, never dropped and never read as benign. Scores in different units are never added; corroboration reports which detectors agree (as `corroboration()` already does). Independence between signals is measured first (M4.2) before any combined claim.

## Entities
machine, process (pid plus start time), user, flow (program to destination), file_set, sequence. Process identity uses boot_id and start time because pids repeat.

## Failure modes
Missing telemetry yields UNKNOWN nodes, not absence of attack. A sensor-health gap on a machine lowers what an investigation may conclude for its window. Findings from a detector with no calibration carry confidence None, never 0.

## Trust boundaries and security
The investigation layer reads; it has no command path. Only GCRF can execute actions. Investigation output is tenant-scoped; no cross-tenant joins. Analyst notes are data and never feed training rows without review.

## Test strategy
Synthetic graphs with known OBSERVED/INFERRED/UNKNOWN labels; a test that an UNKNOWN edge never upgrades to OBSERVED; a test that mixed-unit scores are refused; replay of real captures only through existing read-only tools.

## Status
Finding contract BUILT. Graph, storage and UI PROPOSED. Not to build until the coverage matrix is filled from real replays.
