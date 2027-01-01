# Ghost IT: PR and implementation roadmap

Status: DRAFT. No dates are given. Every PR needs its plan approved before code (G2).
Per-PR template: title, problem, evidence, files to change, prohibited files, design, tests (unit, integration, regression), security checks, acceptance, rollback.

## Phases
| Phase | Goal | Entry | Exit | Approval gate |
|---|---|---|---|---|
| 0 | Verified baseline | repo read | baseline doc accepted; #285 replay result reviewed with input/output hashes | owner runs replay |
| 1 | Documentation set (D1, D2, D3) | baseline accepted | ten documents reviewed | owner review per PR |
| 2 | Telemetry truth (offline) | phase 1 | coverage matrix filled from real replays; discrepancies D1 to D6 closed | owner approves any further VM blocks |
| 3 | Linux detection reliability | phase 2 | R014 and persistence work beat a baseline at the agreed FP budget, or a recorded negative | approval per candidate; shadow only |
| 4 | Windows reliability | test capture finished | field fixes measured on an independent machine | owner approval; data-integrity rule |
| 5 | Evidence and investigation design to build | phase 2 | graph schema reviewed | owner approval |
| 6 | Validation and shadow GO/NO-GO | blockers B1 to B10 resolved | all criteria known | default NO-GO if any UNKNOWN |

Governed learning (D) and controlled response (E) stay design-only until recovery verification is proven.

## Proposed PR sequence
1. D1 docs: baseline, master plan, this roadmap (this branch).
2. D2 docs: Ghost Event Contract v1, telemetry coverage matrix, detection acceptance criteria.
3. D3 docs: investigation, governed learning, response and recovery, validation programme.
4. Record PRs #283, #284, #285: owner decides merge or keep open.
5. M4.1e gate report from the replay results (report only).
6. M4.3 Linux event-name mapping, offline, with existing captures.
7. M4.2 signal independence tests (report first).
8. Read-only trace of the store path (U1) and the flags question (U5, broker owner).
9. Shadow-only detector wiring for one finding (after approval).
10. Windows agent fixes (only after the test capture, with approval).

## Risks
Reading visibility as detection; overfitting to a single physical machine; zero alerts mistaken for quality; disk 98% full on the VM; Windows data-integrity rule; merged code mistaken for proven.
