# Ghost IT: master engineering plan

Status: DRAFT for owner review. Supersedes nothing; cross-references existing documents.
Principle order: evidence before claims; telemetry before intelligence; intelligence before autonomy; verified recovery before learning.

## 1. Non-negotiables (summary; the full 20 are in the owner's programme)
No production code, threshold, model, baseline or response-permission change without owner approval. GCRF is the only action authority and autonomy stays off. No SNN promotion. No fabricated results; negative findings preserved. Missing is never zero. Linux and Windows are reported separately. No Windows agent change until baseline and both Windows captures are finished. Small PRs, never merged without the owner.

## 2. Target pipeline and component status
| Layer | Responsibility | Status today |
|---|---|---|
| Sensors (Linux eBPF/Rust, Windows ETW/C++) | emit events, sensor health, loss counters | BUILT, LIVE in lab; Windows field gaps MEASURED |
| Transport and storage (gateway, lanes, Redpanda, ClickHouse) | carry and keep events | BUILT, LIVE; path to store partly untraced |
| Canonical event contract | one schema, provenance, five observability states | PROPOSED (D2 document; PR #285 has the offline state model) |
| Telemetry quality layer | zero vs missing vs partial vs derived | BUILT offline (PR #285), not wired |
| Deterministic rules | known-bad patterns | BUILT, LIVE, frozen; R014 weak |
| Behavioural scoring | deviation from baseline | BUILT, LIVE; 17 locked features, many dead |
| Deception | canaries, decoys | BUILT; value not quantified |
| Evidence and investigation | OBSERVED/INFERRED/UNKNOWN graph | PARTLY BUILT (finding contract); PROPOSED graph |
| Risk and GCRF | action authority | BUILT, actions off |
| Recovery verification | prove a fix worked | PROPOSED |
| Governed learning | verified, reviewed updates | PROPOSED, design only |

## 3. Workstreams
A Telemetry foundation; B Detection reliability; C Evidence and investigation; D Governed learning (design only); E Controlled defence and recovery (staged R0 to R4, autonomy disabled); F Linux/Windows parity (no Windows parity claim without an independent Windows machine); G Validation (authorised isolated lab only).

## 4. Critical path
Owner-side resources gate every claim: second independent reviewer, about 30 real human verdicts, off-host backup target, release signing key off the platform VM, two more Windows machines, two independent Linux hosts, alert-budget approval, an unseen-variant author. Engineering path: M4.1e.2 replay review, then M4.3 Linux mapping (offline), independence tests (M4.2), baseline shadow replay and beacon evidence, validation, then a shadow GO/NO-GO that defaults to NO-GO if any criterion is UNKNOWN. Windows agent work waits for the test capture.

## 5. Explicitly not built yet
Event-contract code; an OCSF translation layer (reference only); live finding wiring; flags through the live topic; learning, response or autonomy code; Windows agent fixes; any live threshold change; SNN promotion.

## 6. Approval gates
G1 documentation accepted. G2 each PR plan approved before code. G3 any replay or lab run approved by the owner. G4 any contract, schema, model-format, signing or recovery change explained first. G5 any Windows agent change only after the test capture. G6 merge is always the owner's decision.

## 7. Related documents
`docs/production_readiness/BASELINE.md`, `EVENT_CONTRACT.md`, `FEATURE_CONTRACT.md`, `docs/FINDING_CONTRACT.md`, `docs/PRODUCTION_ORGANISM_PLAN.md`, `docs/intelligence/*`, `docs/runbooks/autonomy.md`, and the M4 reports kept in the Ghost IT project.
