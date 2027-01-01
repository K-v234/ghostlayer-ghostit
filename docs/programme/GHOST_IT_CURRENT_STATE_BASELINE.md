# Ghost IT: current-state baseline (1 Jan 2027)

Status: DRAFT for owner review. Documentation only; no production code was changed.
Base: `main` at `4c5b209c8c330b5202af563e483fd1b3fb1e1ff2` (M4.1b merge, PR #282).
Labels: BUILT (code exists), TESTED (tests exist and pass in CI), LIVE (runs in the lab deployment), MEASURED (result from a recorded run), PROPOSED, UNVERIFIED, UNKNOWN. "Merged" is never "proven".

## 1. Open work (GitHub, verified 1 Jan 2027)
| PR | Branch | Head | CI | State |
|---|---|---|---|---|
| #283 M4.1c Linux FP candidates | feat/m41c-linux-fp-candidates | fb8a8a6 | 21/21 | open, not merged, negative result |
| #284 M4.1d behavioural scorer measurement | feat/m41d-behavioural-scorer-measurement | e422efd | 21/21 | open, not merged, negative result accepted provisionally |
| #285 M4.1e.2 observability view | feat/m41e-observability-view | 909b2db | 21/21 | open, not merged, VM replay NOT yet run |
| #255 to #265 | Dependabot | various | not reviewed | open; none touched (see rules on crypto, eBPF, wire-format libraries) |

Decision pending for the owner: merge #283/#284/#285 as records, or keep open.

## 2. Components found in the repository (top-level directories)
Collection: `agent/` (eBPF, Rust sender and control, sidecar), `windows-agent/`. Transport and storage: `gateway/`, `lanes/`, `redpanda/`, `clickhouse/`, `db/`, `archive-replicator/`. Detection: `detection/` (engine, rules, behavioural, ransomware, chain tracker, finding contract), `detectors/`. Intelligence: `model_pipeline/gie/` (research and shadow harnesses), `snn/`, `inference/`, `federated/`, `fl/`, `fp_tracker/`. Deception: `deception/`. Response: `gcrf/`, `playbooks/`, `control/`, `causal-engine/` (legacy autonomous_response.py is not to be reactivated). Trust: `trust/`, `pqcrypto/`, `compliance/`. Operations: `deploy/`, `docker/`, `observability/`, `dashboard/`, `scripts/`, `docs/`. 262 `test_*.py` files tracked.

## 3. Verified facts (read in source or measured)
1. GCRF real actions default to off: `gcrf/engine.py:126` reads `GCRF_ACTIONS_ENABLED`, default "false" (CODE-DERIVED). Autonomy is on only when `GCRF_AUTONOMY` is exactly `on` (`gcrf/test_autonomy.py`, TESTED).
2. Live rule R014 exists in `detection/rules.py:152` (shell reading a script from /tmp or /dev/shm). Its false-positive behaviour is known to be poor; M4.1c produced no accepted fix (MEASURED, negative).
3. Live behavioural scorer uses a locked 17-feature vector (`detection/behavioral/features.py`). M4.1d.1: on the lab data 11 Windows and 7 Linux features are zero everywhere (MEASURED).
4. The Windows `process_exec` event carries the full command line in both `file` and `args` in 100% of 38,979 dev events; the LOLBin feature therefore tests command-line text (MEASURED, M4.1e.1 U3).
5. Windows dev capture (1,823,921 events) contains zero `memory_exec`, `thread_inject`, `token_elevate`, `service_install`, `scheduled_task` (MEASURED, U6). The event names are defined in code; emission is not shown.
6. Linux capture (10,253,605 events) has no `auth_failure`, `ptrace`, `file_write`, `file_delete`, `file_rename`, `file_open` event names; it uses `open`, `write`, `rename`, `unlink` (MEASURED, U2).
7. Store `daddr` coverage for win-test-01 `net_connect` was 0% on 21 to 27 Dec, 3.2% on 28 Dec, 100% from 29 Dec (MEASURED, U7). Cause between builds not verified.
8. `flags` are not in the allow-list of `to_pipeline_event`; whether the live topic carries them is UNVERIFIED (U5, needs broker credentials).
9. `active_hours_deviation` and `session_duration_z` are literal 0.0 in `compute()` (CODE-DERIVED, U9).
10. The M4.1e view tool (PR #285) classifies each feature into five observability states; it is offline and nothing live imports it (BUILT, TESTED, CI 21/21).

## 4. Discrepancies between reports and source/evidence
| # | Claim in a report or plan | What the evidence shows | Action |
|---|---|---|---|
| D1 | Windows agent emits `memory_exec`, `thread_inject`, token/service/task events | Defined in code; zero in the 1.82M-event dev capture | Treat as not emitted until a producer test shows otherwise |
| D2 | Linux C9 "4/4" detections | Came from an `mmap_exec` count outlier for one tool in one scenario; not a general LOLBin result | Do not cite as a general capability |
| D3 | R014 benign volume | 813 stored hits vs earlier 746 vs ~1,026/day figure | Reconcile with a single stated query and window |
| D4 | Plan Phase 2 "restore missing telemetry paths" | Windows agent changes are blocked by the data-integrity rule until the test capture is finished | Split: Linux/offline now, Windows agent after the test capture |
| D5 | Capture export treated as the store | The export is not the store; the path that feeds ClickHouse is not traced (U1 partly open) | Trace path read-only before any claim |
| D6 | (withdrawn) I first suspected the feature contract listed time features as available | `docs/production_readiness/FEATURE_CONTRACT.md` already marks `active_hours_deviation` and `session_duration_z` unavailable; no discrepancy | none; correction recorded |

## 5. Pillars: evidence status
Self-healing: GCRF, backup and recovery code BUILT; recovery verification on the lab NOT shown as proven end to end here. Federation learning: `federated/`, `fl/` BUILT; no measured benefit recorded. Neuromorphic: `snn/` BUILT, shadow-only, no promotion; no baseline-beating result. Deception: `deception/` BUILT and a drill result is recorded on a docs branch; detection value not quantified in this baseline. Post-quantum: `pqcrypto/` BUILT; no compliance claim. None of the five may be claimed without a measured result.

## 6. Not verified in this baseline (UNKNOWN)
Live container state on the lab VM after 31 Dec; the M4.1e.2 replay output and hashes; Linux persistence scenario coverage; second-reviewer and human-verdict availability; off-host backup target; release signing key location.
