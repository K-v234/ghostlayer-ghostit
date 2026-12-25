# Ghost IT — Production-Grade Living Organism Execution Plan

**Plan baseline:** `K-v234/ghostlayer-ghostit` at `4406c363c2e354c2320f40f09baf8a5b9a8598c9` (25 December 2026)

**Purpose:** Convert the current codebase into a reliable, secure, supportable and economically viable cybersecurity product, with a single governed defensive loop and a safe path toward bounded autonomy.

**Scope of this plan:** Build and integrate the engineering foundations, close correctness and operational gaps, create repeatable test systems, and prepare the model lifecycle. **Do not conduct model training, federated rounds, model promotion, or live autonomous rollout in this phase.** Those require a separate training/evaluation plan and human approval.

**Execution principle:** Existing code is not proof of an operational capability. Every capability must be classified and evidenced as one of: `implemented`, `unit-tested`, `integration-tested`, `lab-verified`, `independent-environment-verified`, or `customer-proven`.

---

## 1. Executive decision

Ghost IT does not primarily need more modules. It needs the parts already present to behave as one dependable system.

The most important work is to close the gaps between:

1. **Events being collected** and events being uniquely identified, complete, deduplicated and durably delivered.
2. **Detectors producing alerts** and the system being able to explain, measure and validate those alerts.
3. **A recovery framework existing** and every advertised recovery action having a real, safe executor and independent proof.
4. **A repository that runs in the lab** and a versioned installation that another operator can reproduce on a clean server.
5. **Security controls existing in code** and secure defaults, verified deployment settings, tested recovery and external assurance.
6. **A sophisticated architecture** and a service whose cost per endpoint, support burden and gross margin are actually measurable.

The target is not uncontrolled autonomy. The target is a **continuously observing, evidence-driven, self-maintaining defensive system whose low-risk repair actions are bounded and verifiable, and whose high-impact actions remain governed by explicit policy and human authority**.

### Target organism loop

`Observe → Normalize → Identify → Durably deliver → Remember → Detect → Correlate → Explain → Assess impact → Decide → Authorize → Act → Independently verify → Roll back or commit → Record outcome`

Every transition needs a contract, an observable health signal, and a failure mode. If the system cannot prove a transition succeeded, it must not claim success or continue into a riskier action.

### What “fully autonomous” means in this plan

Autonomy means the system can safely handle a defined class of routine, reversible operational faults without waiting for a person. It does **not** mean that an AI model can freely change its own code, retrain and deploy itself, kill arbitrary processes, alter customer data, or isolate business-critical infrastructure without governance.

Use these policy tiers consistently:

| Tier | Capability | Permitted behaviour |
|---|---|---|
| T0 | Observe | Collect, correlate, detect, explain, alert and recommend. No changes to endpoints or services. |
| T1 | Diagnose | Run read-only probes, gather extra evidence, verify configuration and estimate impact. |
| T2 | Bounded repair | Execute explicitly allowlisted, low-risk, reversible actions on one named resource, under a signed capsule, with preconditions, a lease, rate limits, independent verification and automatic rollback. |
| T3 | Human-authorized response | Isolation, high-impact configuration changes, service restoration with a significant blast radius, or any action whose risk is not within a proven T2 envelope. Require explicit authorized approval. |
| T4 | Prohibited by default | Destructive, broad, irreversible or self-modifying actions: arbitrary process termination, data deletion, tenant-wide policy changes, broad network blocks, autonomous model promotion, autonomous code modification. These need a separate safety and governance decision and are not part of this execution plan. |

Keep the existing GCRF safety architecture as the single authority for real response actions. Do not reactivate the retired legacy response executor.

---

## 2. Verified baseline and the actual blockers

This assessment uses the repository at the baseline SHA above, the 25 December lab handoff, and the current capability and runbook documents. The main CI run is green, but that does not establish product readiness: its visual screenshot comparison still reports mismatches, and the security workflow is explicitly advisory for several scanners.

### Blocker register

| ID | Severity | Gap | Why it holds the product back | Required outcome |
|---|---|---|---|---|
| BL-01 | Critical | Event identity and replay correctness | Windows replay creates additional rows under new IDs; consumers cannot reliably distinguish a replay from a new event. | Stable source event identity and end-to-end idempotent ingestion/storage/alerting. |
| BL-02 | Critical | Telemetry loss under load | Linux has reported a large standard-ring loss under the tested heavy workload; Windows ETW loss metrics are not centrally reported. | Defined capacity envelope, pressure control, central loss reporting and enforceable telemetry SLOs. |
| BL-03 | Critical | Clean, reproducible server deployment absent | Compose overlays and environment-specific file lists are not a release-grade installation contract; stale startup instructions remain. | One versioned deployment manifest, clean-machine install, upgrade, rollback and rebuild tests. |
| BL-04 | Critical | Detection quality unknown | There is no defensible fleet-level true-positive, miss or false-alert rate. Some behavioural features are estimates or placeholders. | A labelled evaluation harness, correct feature/event contracts and measured results before making performance claims. |
| BL-05 | Critical | Recovery actions incomplete | Endpoint collector restart is a narrow real action; the consumer-lag adapter advertises actions but its executor intentionally raises “no executor is registered.” | An explicit action registry where every advertised action is implemented, tested and independently verified. |
| BL-06 | Critical | Multiple decision/response paths | The legacy Cortex/AutonomousResponse path is retired for execution but still participates in decision-side effects. GCRF must be the sole real action authority. | One decision/action path with clear event contracts and no duplicate or obsolete side effects. |
| BL-07 | High | Causal identity and memory are not consistently safe | PID-only graph/world-model state can collide across endpoints, boots or PID reuse; the GNN is not validated for live use. | Tenant/endpoint/boot/process-instance identity throughout graph and memory; deterministic evidence first. |
| BL-08 | High | Model lifecycle paths conflict | New gated `model_pipeline/learn.py` coexists with older synthetic-fallback training/export and registry/updater paths. The older path can sign a generated model. | One canonical, fail-closed model lifecycle; durable model storage and auditable manifests. No training in this plan. |
| BL-09 | Critical | Disaster recovery incomplete | PostgreSQL restore is tested, but the full service rebuild, off-host copy, object/archive recovery and total RTO are not proven. | Successful spare-machine rebuild from off-host backups with measured RPO/RTO and end-to-end checks. |
| BL-10 | Critical | Security assurance gaps | Scanner jobs are advisory; control-plane exposure depends on firewall configuration; external pen test and Windows code signing are absent. | Secure defaults, enforceable CI security gates, tested network boundaries and an external assurance plan. |
| BL-11 | Critical | Data protection gaps | PII detection is heuristic; retention/erasure coverage across stores is incomplete; privacy/DPA drafts need legal review. | Data-flow inventory, tenant-bound deletion/retention controls, audit evidence and legal sign-off. |
| BL-12 | High | Windows not productized | One lab PC and a live collector are not a supported Windows installation experience. | Installer, enrollment, code signing, clean install, upgrade, uninstall and telemetry parity tests. |
| BL-13 | High | Threat Mesh positive path unproven | Key rejection is tested but a real authenticated sender-to-receiver broadcast has not been proven end to end. | Authenticated positive/negative integration tests with tenant/deployment identity validation. |
| BL-14 | High | Product economics unknown | No proven per-endpoint infrastructure cost, support time, retention cost or capacity model. | Metering, load profiles and cost-to-serve dashboard before pricing or margin claims. |
| BL-15 | Medium | Capability and documentation drift | Capability register and startup/recovery docs contain stale labels and claims. | One maintained source of capability truth and generated/validated documentation. |

### Specific evidence to preserve in the plan

- The Windows ACK test showed replay recovery but also duplicate accounting: 461 process-exec rows for 400 launches after a sidecar kill/reconnect, and only 397 of 400 process exits. ETW loss counters were zero during that run; this does not prove complete event correctness. See the 25 December handoff and `docs/runbooks/windows-ack-protocol.md`.
- Linux AG-01 successfully reported telemetry loss centrally: the heavy-load test reported 118,574 standard-ring events lost in 30 seconds, critical ring loss was zero, and 300/300 critical exec events arrived. This is valuable visibility, but it is a loss measurement, not a prevention mechanism. The Windows counter path is still local to `collector.log`.
- The acceptance suite includes valuable live lab drills, but some use same-host network namespaces, Docker-bridge probes and VM-only helper scripts. Do not label those independent-machine or customer validation.
- `gcrf/engine.py` already contains a substantial eight-stage recovery transaction. Keep and extend this rather than replacing it. The immediate gap is executor/adapter coverage and proof for each advertised action.
- `gcrf/adapters.py` currently advertises consumer recovery actions while `run_action` raises `ActionNotExecutable`. Correct the capability contract before enabling any policy.
- `causal-engine/autonomous_response.py` explicitly marks the old action path retired and refuses execution. Preserve that restriction; route any approved real action only through GCRF.
- `causal-engine/README.md` and GraphSAGE code identify the causal GNN as partial/unvalidated; do not promote random/untrained weights into the live path.
- `model_pipeline/learn.py` has the stronger candidate/build/shadow/promotion gates. The older `model_pipeline/train.py` can fall back to synthetic data and the old exporter signs on export. Reconcile the two paths before any future training plan.
- PostgreSQL has a useful encrypted, restore-tested backup path. The broader platform does not yet have a proven full off-host restore/rebuild. Existing readiness/off-host scripts are useful foundations but must be run against a real second host and a spare VM.

---

## 3. Work that must NOT be done now

The cloud engineering agent must not spend this cycle adding breadth while the core organism remains fragmented.

Do not:

- Train or fine-tune Isolation Forest, SNN, GraphSAGE or any other model.
- Run a federated-learning round or change privacy budgets.
- Promote, sign or deploy a newly trained production model.
- Enable production ONNX scoring or autonomous model reload as a shortcut.
- Turn on autonomous isolation or other T3/T4 actions on the live lab or any customer endpoint.
- Reactivate `causal-engine/autonomous_response.py` or create a second real action executor.
- Add RL-based destructive response. RL is not required for a safe, production-grade organism.
- Enable Firecracker honeypots, moving-target defence, WireGuard announce, email phishing integration, DoH or SIEM expansion merely to increase feature count. Keep these parked unless an explicit customer requirement and validated data source justify them.
- Build multi-region/marketplace/plugin-platform infrastructure before deployment and service demand justify it. Design clear interfaces, but do not create premature distributed complexity.
- Rewrite the whole repository or replace the telemetry pipeline, GCRF, DB or agent architecture without a specific measured defect and a migration plan.
- Alter live secrets, revoke/rotate production keys, change the lab VM, install packages on customer machines or run destructive live drills.

This cycle may build model-data capture, labels, evaluation reports, artifact manifests and safe model-lifecycle interfaces. It must leave actual model training and promotion disabled for the later dedicated training phase.

---

## 4. Execution phases and dependency order

Execute the phases in order. A phase is complete only when its acceptance criteria pass and the resulting evidence is attached to its PR. Work may be parallelized only when the dependency table permits it.

### Phase 0 — Establish a reliable engineering baseline

**Objective:** Ensure the agent understands the actual repo and does not build on stale assumptions.

**Tasks**

1. Check out the exact baseline SHA. Record branch, working tree, submodules, build tools and required test services.
2. Run the complete existing CI/test matrix locally or in isolated CI. Capture failures without “fixing” unrelated warnings blindly.
3. Produce a component map: Linux agent, Windows collector/sidecar, gateway, pipeline, broker, stores, detection, causal engine, GCRF, control plane, dashboard, model pipeline, compliance and deployment layers.
4. Generate an implementation inventory with one label per feature: live, tested, simulation, built-not-wired, not built, retired. Include the exact code entry point and evidence link.
5. Identify all Compose overlays used by each running service and all required environment variables, volumes, secrets, ports and health checks. Do not start/recreate live services to discover them.
6. Create a machine-readable engineering backlog (for example `docs/production_readiness/WORK_ITEMS.yml`) where every task has ID, severity, owner area, dependencies, test command, acceptance conditions and evidence path.
7. Update documentation only after verifying the source code; do not relabel a capability as live just because code exists.

**Deliverables**
- `docs/PRODUCTION_ORGANISM_PLAN.md` — this plan, refined against repo reality.
- `docs/production_readiness/BASELINE.md` — exact SHA, tests and findings.
- `docs/production_readiness/CAPABILITY_MATRIX.yml` — machine-readable status.
- `docs/production_readiness/WORK_ITEMS.yml` — dependency-aware backlog.

**Acceptance**
- A new developer/agent can reproduce the baseline test commands from the document.
- No code path is called live without test evidence.
- All following tasks have stable IDs and dependency links.

### Phase 1 — Define the canonical event and identity contract

**Objective:** Every endpoint event has the same meaning and a stable identity from capture to final storage.

**Tasks**

1. Define a versioned canonical event envelope. At minimum include:
   - `schema_version`, `event_id`, `tenant_id`, `endpoint_id`, `platform`, `agent_version`, `sensor`, `boot_id`, `source_sequence`, `event_time`, `ingest_time`.
   - process identity: PID, parent PID, process start key/time, image/path, user identity where available.
   - event type, normalized attributes, severity/priority, source loss counters and provenance.
   - explicit nullable/unknown semantics; never silently turn unavailable values into zero.
2. Define canonical event names and an explicit mapping layer for Linux and Windows (for example process start/exec, process exit, file open/write, network connect, auth failure). Preserve original source event name in an `original_type` field for forensics.
3. Define stable `event_id` generation from endpoint identity + boot identity + monotonic source sequence + sensor namespace. Do not derive IDs only from payload hashes: repeated identical events can be legitimate separate actions.
4. Ensure the Linux and Windows agents persist or safely recover their source sequence across process restarts and retain the same IDs when replaying an outbox item.
5. Define process-instance identity independent of PID reuse: endpoint + boot + PID + ProcessStartKey or reliable creation timestamp. Link process exits to the exact process instance.
6. Add JSON Schema/Protobuf/typed contract definitions and generate/validate both agent and backend mappings where practical.
7. Make the contract tenant-aware at every boundary. Reject or quarantine events that claim a tenant/endpoint inconsistent with the authenticated certificate identity.
8. Add compatibility rules: readers accept supported prior schema versions; writers emit the current version; unknown fields are preserved or safely ignored; breaking changes require migration/version review.

**Files/areas to inspect and change**
- `agent/rust/src/events.rs`, `agent/rust/src/lossreport.rs`, sender/outbox code.
- `windows-agent/src/ghost_event.h`, `windows-agent/src/etw_provider.cpp`, `windows-agent/src/event_serializer.cpp`.
- `agent/winsidecar/src/lib.rs` and ACK protocol.
- gateway ingest and pipeline normalization (`gateway/`, `pipeline/`).
- storage schemas and migrations; dashboard API event serializers.

**Acceptance tests**
- Golden contract tests for representative Linux and Windows event fixtures.
- Same event replayed 10 times retains exactly one `event_id`.
- Two identical but distinct source events have different IDs.
- Reboot/agent restart does not reuse IDs within a boot or across boot identities.
- PID reuse does not merge two process instances.
- Tenant identity mismatch is rejected and logged without storing under the wrong tenant.
- Old supported schema fixtures still ingest correctly.

### Phase 2 — Make telemetry durable, deduplicated and loss-aware

**Objective:** Delivery semantics are measurable, duplicate-safe and honest under pressure.

**Tasks**

1. Implement end-to-end idempotency using `event_id`:
   - gateway accepts the same event more than once without creating multiple logical events;
   - persistent dedupe state survives service restart;
   - storage writers and alert/incident consumers are idempotent;
   - dedupe retention is at least as long as the maximum supported replay window;
   - duplicate counts are observable, not silently discarded from metrics.
2. Preserve ACK-after-durable-write semantics. Ensure the ACK identifies the exact event sequence accepted and is never sent before outbox/receiver durability is confirmed.
3. Investigate the three missing Windows process exits. Add ETW ProcessStartKey or another validated process-instance key; verify provider filtering, stop event handling, PID reuse and collector shutdown/reconnect. Produce a per-event reconciliation report.
4. Add Windows telemetry-loss reports to the durable central lane. Include ETW `EventsLost`, real-time buffer loss and written-buffer counters, reset/delta semantics, counter wrap, agent restart and quiet-period behaviour. Keep local diagnostics too.
5. Improve Linux standard-lane backpressure. Do not simply increase ring size as the sole fix. Measure producer/consumer rates, define queue budgets, expose queue depth and drop reasons, tune batching, avoid blocking critical capture, and make load shedding an explicit policy.
6. Ensure critical events are never silently discarded. If critical capacity is exhausted, record the failure through an independent durable mechanism and raise endpoint health degradation. Do not make impossible “zero loss under arbitrary load” promises.
7. Ensure telemetry-loss reports themselves use a durable lane and cannot be indefinitely suppressed by the very queue overload they report.
8. Investigate the 159/1,032 `net_connect` rows with `ppid == pid`. Reproduce with trace fixtures and compare raw kernel/ETW source metadata with normalized records. Fix the root cause or document a source-specific semantic reason; do not blanket rewrite the value.
9. Verify the `detection/behavioral/features.py` event-type mappings against canonical events. Replace estimates such as outbound bytes inferred from connection count with actual observed byte counters where available; otherwise mark feature as unavailable/estimated and exclude it from training data. Replace hard-coded `auth_failure_rate=0.0` with a real source or explicitly unavailable state.
10. Add per-endpoint sequence-gap detection, duplicate-rate monitoring, last-event age, sensor health and central telemetry-loss dashboards.
11. Produce a signed or otherwise integrity-protected event replay test corpus with deterministic timestamps and expected IDs.

**Acceptance tests**
- Kill collector/sidecar/gateway during a generated workload; restart; assert all acknowledged events are present once logically and every duplicate is counted.
- Replay the same outbox 1, 2, 10 and 100 times; stored logical event count remains stable.
- Force sequence gaps and prove the platform detects and surfaces them.
- Generate overload at multiple rates; report drop/queue curves and confirm critical and standard lane policies behave exactly as specified.
- Windows loss counters appear in the dashboard/central store after a test ETW loss condition.
- Process-start/process-exit reconciliation reaches the documented target with zero unexplained missing exits in the chosen acceptance workload.
- The `ppid == pid` root cause has a regression test.

### Phase 3 — Make the event-processing pipeline fault-contained and observable

**Objective:** One slow detector, failed side store or broker outage cannot silently stop the organism or corrupt state.

**Tasks**

1. Decompose the oversized event processing loop in `detection/engine.py` into named stages: parse/normalize, identity resolution, enrichment, feature update, deterministic detection, behavioural scoring, correlation, alert publication, state persistence and metrics.
2. Give each stage a clear input/output contract, timeout or bounded-work policy, error counter and retry/dead-letter behaviour.
3. Extend exception isolation beyond the existing detector calls. The remaining enrichment, PID/entity cache, Cortex feed, temporal memory and adaptive-threshold work must not crash the whole consumer loop.
4. Define which stages are allowed to skip, retry, quarantine or fail closed. Never skip an alert publish or sequence/checkpoint update without a durable failure record.
5. Make checkpoints and offsets advance only after downstream durable success. Test restart between every write/commit boundary.
6. Add bounded retry with jitter, dead-letter queue, poison-event quarantine and a replay command that preserves event IDs and tenant identity.
7. Add readiness/liveness/dependency health for every service, including state-store age, broker connection, consumer lag, Parquet flush delay, ClickHouse insert errors, DB pool status, GCRF loop age and command channel availability.
8. Add dashboards and alerts for: event ingest rate, loss rate, duplicate rate, sequence gaps, P50/P95/P99 processing latency, detector error rate, alert rate, consumer lag, disk pressure, archive lag, endpoint check-in age, command completion and recovery success.
9. Make metrics tenant-safe. Aggregated operational metrics must not leak another tenant's command lines, paths or identifiers.
10. Replace silent exception swallowing in critical paths with structured, redacted diagnostics and an explicit degraded state.

**Acceptance tests**
- Inject exceptions into each processing stage and prove the consumer continues or moves the event to quarantine according to policy.
- Stop/restart Redpanda, Postgres, ClickHouse, Redis and object-store test services independently; prove bounded recovery and no false success.
- Fill a test filesystem; prove no offsets advance for undurable writes and queued data drains exactly once after recovery.
- Replay a poison event; prove it cannot create an infinite retry loop.
- Dashboard shows degraded health and the correct tenant-scoped evidence.

### Phase 4 — Make GCRF the complete, single, safe repair authority

**Objective:** Convert the existing generic recovery transaction into a real, limited set of proven repairs, and remove ambiguous parallel action paths.

**Tasks**

1. Preserve the eight-stage GCRF transaction: observe, diagnose, impact, select signed capsule, lease/checkpoint, execute, independently verify, commit/compensate.
2. Implement a central `ActionRegistry`/adapter contract. An action may be advertised as supported only when its executor is registered, all preconditions are implemented, its rollback or compensation is defined, and tests exist.
3. Fix `ConsumerLagAdapter`: either implement safe executors for `restart_consumer`, `pause_deep_lane`, `replay_from_committed` or remove those actions from `supported_actions()` until fully implemented. No capsule may select a placeholder action.
4. Add adapters in this order, only where a real executor and proof source exist:
   - endpoint collector probe/restart (existing, strengthen and standardize evidence);
   - stateless detection/enrichment worker restart with bounded restart count and health proof;
   - consumer group recovery with offset checkpoint and no-gap verification;
   - archive replication retry/reconciliation without deleting source data;
   - agent self-watch repair/restart only after verifying the agent is not compromised;
   - bounded storage/queue pressure actions that do not delete events or alter retention.
5. For every adapter define: observed signals, diagnosis, false-positive guards, dependencies, criticality, blast radius, action allowlist, signed capsule schema, preconditions, idempotency key, deadline, lease/fencing behaviour, checkpoints, independent witnesses, rollback, retry budget, rate limit, circuit breaker and escalation.
6. Use a risk catalog for endpoints and platform services. Process-name heuristics alone are insufficient to estimate business criticality. Add explicit customer/service ownership and operator-configured criticality; unknown means no autonomous repair.
7. Require multiple independent witnesses for repair. At least one witness must not be the component being repaired. Examples: agent-reported status + new central telemetry + external probe; worker restart + broker offset progress + downstream output.
8. Ensure isolation remains T3/human-authorized by default. GCRF should not turn a detector score into a real isolation by bypassing the isolation desk.
9. Add a global autonomy kill switch, per-tenant and per-resource kill switch, policy expiry, signed policy/version, immutable audit record and safe “disable actions immediately” procedure. A key missing or unverifiable must force observation-only mode.
10. Remove the old real-action pathway completely from the execution graph. `causal-engine/autonomous_response.py` stays retired; `causal-engine/decision.py` may produce evidence/recommendations but must not execute, duplicate, or independently authorize endpoint actions. Route an explicit structured recommendation to GCRF or to the operator workflow.
11. Separate security-compromise handling from routine service recovery. For suspected tampering/compromise: preserve evidence, contain only through approved policy, never “repair” or restart away evidence.
12. Add action dry-run previews and per-action operator explanations showing evidence, expected impact, risk envelope, rollback, and verification plan.

**Acceptance tests**
- For every supported action: successful repair, failed precondition, timeout, lost lease, duplicate command, stale approval, capsule expiry, signer revocation, failed witness, rollback success and rollback failure.
- Prove no action occurs when command keys are missing, trust data is unreadable, clock/capsule validity is uncertain, dependencies are unknown, or the kill switch is active.
- Prove no T3 action runs without distinct authorized requester and approver.
- Prove legacy Cortex action code cannot execute a command, even if old environment variables are set.
- Each action has one live disposable-lab test and machine-readable evidence.

### Phase 5 — Build trustworthy causal memory and context

**Objective:** The organism understands the relationship between processes, files, network flows, users and business services without cross-tenant or PID-reuse collisions.

**Tasks**

1. Standardize entity keys to include tenant, endpoint, boot and process-instance identity. Remove production reliance on bare `pid:<n>` identifiers.
2. Update graph nodes/edges and the world model to use stable entity keys. Include parent process instance, file identity/path metadata, network tuple and timestamp/sequence provenance.
3. Add explicit edge provenance: source event IDs, sensor, confidence, timestamp and schema version. A graph conclusion must be traceable to raw records.
4. Add graph lifecycle: bounded memory, time windows, TTL/retention, compaction, endpoint restart handling, PID reuse and tenant deletion.
5. Add service/dependency context: which processes are part of a customer-declared service, what depends on them, and which actions could affect them. Unknown dependencies must block T2 autonomy.
6. Replace simplistic criticality as the only control with explicit policy and customer/administrator metadata. Name-based heuristics may be hints, never the final safety decision.
7. Make graph ingestion incremental and restart-safe. Replace in-memory-only offsets/seen PID tracking with durable, replay-safe checkpoints.
8. Keep deterministic provenance and semantic invariants as the production evidence layer. Keep GraphSAGE isolated in shadow/off mode until a later data/training/evaluation plan proves it.
9. Prevent the same event from entering the graph multiple times through replay by using stable event IDs.
10. Add explainability payloads that link every incident narrative to the source events and rule/model versions.

**Acceptance tests**
- Same PID on two tenants, two hosts and two boots never collides.
- PID reuse on one host produces a new process node and correct parent/child edges.
- Graph state survives restart with no duplicate edges or lost offsets.
- Tenant erasure removes/invalidates its graph and cached derived state according to retention policy.
- A causal explanation can be reconstructed from persisted source event IDs.
- GraphSAGE remains unused for production action decisions unless separately approved after training evaluation.

### Phase 6 — Make detection measurable before making it smarter

**Objective:** Build the measurement and evidence system required to know whether Ghost IT detects attacks accurately and efficiently. This phase prepares the later training phase but does not train models.

**Tasks**

1. Lock the canonical event-to-feature contract. Audit every one of the 17 behavioural features against actual Linux and Windows capture. For each feature define source, units, window, missing-data behaviour, validity range and platform coverage.
2. Remove fake precision. Features derived from estimates must be tagged as estimates and excluded from training/evaluation claims until validated.
3. Build deterministic replay of labelled benign and adversarial traces with a documented source, license, platform, attack technique, collection version and expected outcome.
4. Build an attack-validation harness mapped to supported MITRE ATT&CK techniques. Start with the techniques the product explicitly claims to detect; do not equate MITRE mapping text with actual coverage.
5. Record labels with provenance: true positive, false positive, false negative/missed attack, benign, unknown, and reviewer identity. Maintain immutable label history and adjudication state.
6. Add metrics per platform, detector, rule/model version and tenant-safe archetype: precision, recall, miss rate, false alerts per endpoint-day, alert volume, MTTD, MTTR, processing latency, resource use and sensor coverage.
7. Add a dashboard/report showing denominator, time window, labelled sample size, missing labels and confidence intervals. Never show a percentage without its denominator and validation scope.
8. Add detector regression tests for every closed false positive and confirmed detection. Every rule change must re-run the corpus.
9. Add alert-quality workflow: operator can label/annotate an alert, reopen a prior verdict, mark uncertain, group duplicates and trace a verdict to exact rules/features/events.
10. Keep `model_pipeline/learn.py` read-only or in candidate-only mode. Ensure no candidate can be signed or loaded by production during this phase.

**Acceptance tests**
- Known benign and attack replay fixtures produce deterministic expected detector outputs.
- Feature tests prove all required event fields exist and the units/calculation are correct.
- Every published detection metric includes dataset, label policy, sample count, time window, version and uncertainty.
- A new detection rule cannot be merged without its regression fixtures and documented expected false-positive/false-negative impact.
- No training command, federated round or production model promotion runs.

### Phase 7 — Unify and harden the model lifecycle (plumbing only)

**Objective:** Make future training safe, reproducible and reversible without conducting the training itself.

**Tasks**

1. Designate `model_pipeline/learn.py` as the only future candidate build/shadow/promote/rollback workflow, after reviewing and testing its gates. Mark older training/export/updater paths deprecated or remove them if unused.
2. Remove or guard the synthetic-fallback path so synthetic data can never be signed with a production key. The production training command must fail closed when real-data provenance and minimum requirements are absent.
3. Separate candidate artifact generation from signing. CI uses throwaway keys only. Production signing occurs only on the controlled release machine or an approved key service.
4. Persist model artifacts, registry, highest accepted versions and manifests outside ephemeral container layers. Add volume/mount and restore tests.
5. Require manifests to include model ID, semantic version, monotonic version, feature schema hash, training data provenance hash, code commit, evaluation report hash, build environment, creation/expiry, signer, signature and intended deployment channel.
6. Verify both required signatures and policy trust before load. Test key expiry, revocation, downgrade, missing manifest, corrupted model, mismatched feature schema and revoked signer.
7. Ensure rollback creates a new monotonic signed version and actually swaps the running model only after validation; do not merely select a prior registry entry.
8. Add a model reload canary: candidate loads in shadow process, reports errors/latency/score drift, then remains shadow until an authorized release decision.
9. Add per-tenant model policy only if models are tenant-specific; otherwise clearly document global/shared model scope and prevent tenant data leakage.
10. Keep model reload, model promotion and ONNX scoring disabled for production until the later training plan passes its own acceptance gates.

**Acceptance tests**
- Synthetic bootstrap data is refused by production signing/promotion.
- A model file or manifest changed after evaluation is refused.
- An older model version is refused after a higher version was accepted.
- Container recreation preserves registry/version state.
- Failed new model load leaves the previous verified model active and reports the failed swap.
- CI never receives production private keys.

### Phase 8 — Productize Linux and Windows installation and operations

**Objective:** A clean-machine operator can install, enroll, upgrade, roll back and remove the platform and its agents without relying on undocumented lab state.

**Server deployment tasks**

1. Inventory the valid current Compose overlays and define named deployment profiles such as `dev`, `pilot-single-node` and `production`. Do not combine all overlay files indiscriminately.
2. Create one versioned deployment manifest per profile containing services, Compose files or generated config, required volumes, exposed ports, secrets, health checks, dependencies and optional capabilities.
3. Build a validator/compiler that checks the manifest, resolves environment variables, validates volumes and ports, and prints a dry-run deployment plan. Preserve the exact resolved deployment manifest with the installed version.
4. Replace stale `start.sh` behaviour with a thin wrapper over the canonical installer/CLI. It must not advertise old ports or start retired services.
5. Implement `ghostit-server install|status|upgrade|rollback|backup|restore|uninstall` or an equivalent documented CLI. Make install idempotent and upgrade reversible.
6. Add preflight checks: OS/kernel, CPU/RAM/disk sizing, Docker/Compose version, BTF/eBPF requirements, time sync, DNS, ports, certificates, storage, backup target and secret presence.
7. Generate no long-lived secrets in source control. Store encrypted secrets/config with restrictive file permissions; make secret provisioning explicit and support operator-controlled key unseal.
8. Configure replay-state persistence, data volumes, model registry volumes, WAL/outbox volumes and backups as part of the profile—not by undocumented manual compose lists.
9. Put the dashboard behind a documented TLS reverse proxy or supported managed ingress. It must not be exposed over plaintext to a customer network. Keep the API bound to loopback behind the proxy where appropriate.
10. Bind control port 9444 to private/admin interfaces by default. Restrict gateway 9443 to configured endpoint networks. Include firewall dry-run, timed rollback and verification tests.
11. Record deployment manifest, version, image digests, migration level and current health in a release manifest.
12. Provide restore-tested upgrade and database migration instructions. Do not delete old volumes or run `--remove-orphans` as a generic cleanup.

**Linux agent tasks**

13. Build a release bundle with signed binary, BPF object, checksums, provenance and versioned schema.
14. Test enrollment folder creation, secure transfer, install, service health, certificate rotation, agent update, rollback, uninstall and local outbox retention on a fresh supported Linux VM.
15. Test a second and third independent machine, not another namespace on the same host.

**Windows tasks**

16. Create a reproducible Windows build and packaging pipeline (MSI or signed installer), with clear service registration, permissions, logs, diagnostics, update and rollback.
17. Implement one-command enrollment/install, certificate lifecycle, uninstaller and supported upgrade path.
18. Add code-signing integration but do not claim signed releases until an actual Authenticode certificate has been provisioned and the resulting signatures verified on clean Windows hosts.
19. Test clean Windows 10/11 supported versions, reboot, service restart, sidecar crash/reconnect, ETW loss reporting, uninstall/reinstall and upgrade rollback.
20. If a signing certificate is not yet available, deliver the installer pipeline and a clearly marked unsigned development package; do not label it customer-ready.

**Acceptance tests**
- A fresh supported Linux server can be installed from the documented release bundle with no undocumented local files.
- A fresh Linux endpoint can enroll and report events; second and third independent endpoint onboarding pass.
- Upgrade and rollback preserve data, certificates, sequence state and service availability within documented bounds.
- Fresh Windows machine install/upgrade/uninstall succeeds once signed release prerequisites are available.
- No default customer-facing dashboard or control channel is plaintext/open to arbitrary networks.

### Phase 9 — Security, privacy and data governance

**Objective:** Turn security design into enforced deployment policy and complete the data lifecycle across every storage system.

**Security tasks**

1. Make production security configuration fail closed: required mTLS, certificate identity binding, protected internal APIs, exact CORS origins, safe debug settings and private management ports.
2. Make the control port inaccessible from endpoint/public networks by default. Require explicit admin network/VPN configuration.
3. Review every Compose profile for published ports, privileged containers, host mounts, capabilities, read-only filesystems, non-root user, secret exposure and pinned image digests.
4. Fix security scanner reliability first. Pin tool versions, verify download/install, emit machine-readable SARIF/JSON, and separate tool failure from a clean scan.
5. After the existing baseline is triaged, make critical/high exploitable new findings blocking. Provide documented temporary exceptions with owner, reason and expiry; do not make every informational warning an unreviewed blocker.
6. Enable/verify Dependabot alerts and update configuration for dependency updates. If a GitHub account-level switch needs an owner, create a manual action in the release checklist.
7. Scan full git history for secrets. Ensure revoked keys remain revoked; remove sensitive material from future snapshots and record the remediation. Do not claim a history rewrite is complete unless the owner performs and validates it.
8. Generate SBOMs for server and agent releases, verify image provenance and record artifact hashes.
9. Create an external penetration-test scope and remediation tracker. Internal tests are not a substitute for independent review.
10. Add an integration interface for managed KMS/HSM. Treat SoftHSM as a development/test provider, not proof of hardware-backed protection. Actual hardware/managed key custody requires a provisioned provider and operator validation.
11. Complete PQ transport protocol review separately: transcript binding, downgrade resistance, algorithm standardization, interoperability and a documented threat model. Until then, restrict claims to the exact hybrid lab transport tested. Do not claim post-quantum certification or compliance.

**Privacy and data tasks**

12. Build a data catalog covering ClickHouse, Parquet, object store, Postgres, DuckDB/world model, behavioural feature logs, Redpanda topics, backups, metrics, logs, model artifacts and support exports.
13. For every data field record purpose, tenant key, sensitivity, whether it can contain personal data, storage location, retention period, replication path and erasure method.
14. Replace the path-only PII heuristic as the sole protection with a field-level classification strategy, minimization, controlled access and customer-configurable collection where appropriate. Never imply the heuristic detects all personal data.
15. Enforce tenant identity and retention at every sink; write automated tests to search for cross-tenant reads/writes and untagged telemetry.
16. Implement a durable erasure workflow that enumerates every in-scope store, tracks per-store progress, retries safely, proves deletion, and reports stores it cannot instantly erase (for example immutable backups or broker retention). Define purge on backup expiry.
17. Add retention for currently open tables/state: `fl_*`, `gcrf_*`, response outcomes, isolation proposals, DuckDB state, Kafka topics, object store versions, operational logs and backups. Retention must be configurable but bounded by policy.
18. Reconcile retention vs evidence/audit obligations; avoid deleting command/audit evidence without a documented legal and security decision.
19. Test erasure failure/retry, ClickHouse error, archive/object-store failure, replay/in-flight events, backup expiry and tenant offboarding.
20. Complete the Privacy Notice and DPA drafts with actual deployment location, subprocessors, support access, retention, erasure boundaries, incident process and customer duties. Obtain external legal review before making a compliance claim or activating breach-notification automation.
21. Keep residency enforcement labelled as advisory until it truly blocks prohibited placement and has a tested fail-closed policy.

**Acceptance tests**
- No tenant can query or receive another tenant's events, incidents, graph, files or model metadata in the integration suite.
- An erasure operation provides per-store evidence and cannot silently report complete while a target store failed.
- Retention jobs have dry-run, bounded batches, audit record and restore/retention tests.
- Security workflow reports a valid scan result or an explicit scanner-tool failure; it never silently treats scan failure as pass.
- All externally reachable ports match an approved profile and a test from an unauthorized network is rejected.

### Phase 10 — Operational resilience, backup and disaster recovery

**Objective:** Recover the whole product—not just PostgreSQL—after realistic faults and prove recovery time.

**Tasks**

1. Decide which stores are source of truth and which can be rebuilt. Document dependencies and recovery order.
2. Define RPO/RTO targets for the pilot and future production profile. Do not publish numbers until a full drill measures them.
3. Enable off-host encrypted copies on an actual second host/object store, with hash verification and monitoring. Keep backup encryption keys in a separate, access-controlled location.
4. Back up or prove reproducible rebuild of: Postgres, ClickHouse (or its source archive), Parquet/object store, Redpanda offsets/state where required, gateway replay state, GCRF capsules/state, dashboards/config, certificates/keys and model registry.
5. Ensure the Parquet/object archive itself has replication and integrity checking. Do not assume ClickHouse can be rebuilt unless the archive is complete and tested.
6. Run a full spare-VM rebuild using only the documented release manifest and off-host data. Do not reuse the original VM's home directory or undocumented helper scripts.
7. Validate that endpoints reconnect, sequences remain correct, events flow, incidents persist, dashboard is accessible, control-plane approvals work and GCRF defaults back to safe mode after recovery.
8. Conduct controlled fault injection: service crash, broker outage, Postgres outage, ClickHouse outage, object-store outage, disk pressure/full, certificate expiry/revocation, DNS failure, clock skew and loss of the command key.
9. Add a recovery runbook and test evidence for each scenario. Measure time to detect, restore, reconcile queues and resume normal operation.
10. Add automatic post-recovery reconciliation: event sequence gaps, duplicate count, consumer offsets, stale endpoint status, archive completeness and recovery state.

**Acceptance tests**
- Fresh spare VM rebuilt from off-host backups with no access to original VM filesystem.
- All required tenants/endpoints, policies, approvals, command audit and incident records restored.
- Endpoint reconnect and new events are visible after rebuild; replay does not duplicate logical events.
- Measured RTO/RPO reported with timestamp, data size, version and test scope.
- Failed backup/replication is visible in the operator dashboard and does not overwrite the last known-good backup.

### Phase 11 — Product economics and commercial operability

**Objective:** Make the product capable of supporting profitable contracts rather than merely running technically.

**Tasks**

1. Add tenant-level metering for enrolled endpoints, active endpoints, event volume, retained GB, archive GB, ingest/egress, detection CPU/memory, model inference time, GCRF recovery operations and support interventions.
2. Add aggregate infrastructure metering: per-service CPU/RAM, disk IOPS, network, broker storage, ClickHouse storage, archive/object cost, backup cost and log volume.
3. Build a cost-to-serve report that attributes monthly infrastructure and support cost to tenant and endpoint cohort. Protect tenant isolation and avoid exposing one tenant's data to another.
4. Benchmark the full stack at explicit endpoint cohorts (for example 5, 20, 50, 100 and 500). These are test points, not capacity claims. Record event rate per endpoint, burst factor, retention, CPU/RAM/disk, ingest latency, loss, duplicates, query latency and recovery performance.
5. Define service limits from measured performance: supported endpoint count per node, event-rate envelope, data retention options, telemetry sampling/priority policy and overage behaviour.
6. Add quota and backpressure policy that protects platform stability without silently discarding security-critical data. Alert before customers exceed limits.
7. Measure onboarding time, certificate issuance/rotation, upgrade effort, incident review time, false-alert handling time and support hours per customer.
8. Build internal operational reports for gross cost per endpoint/month, gross margin by tier, customer acquisition/onboarding cost inputs, support burden and infrastructure utilization. Use actual bills and observed workload, not guessed cloud pricing.
9. Create service tiers only after cost and workload are measured. Candidate dimensions include endpoint count, retention duration, response features, support window and deployment topology. Do not invent fixed prices in this engineering plan.
10. Document which HA/failover capabilities belong in a paid production profile. Keep a single-node design-partner profile where appropriate, but never market it as highly available.
11. Add license/entitlement enforcement only after tenant metering and offline/failure behaviour are specified; never let a billing service outage disable protection unexpectedly.
12. Define customer operations: onboarding/offboarding, support escalation, service health, incident communication, maintenance windows, SLA reporting and upgrade cadence.

**Acceptance tests**
- Per-tenant usage totals reconcile with source service metrics within a documented tolerance.
- Benchmark report shows resource and cost curves for each test cohort.
- Sales/service limits are based on measured capacity and a stated safety margin.
- A sample customer-month cost report can be generated without manually querying containers.
- Customer entitlements cannot cause data loss or silently turn off critical monitoring on billing-service failure.

---

## 5. Dependency map and allowed parallel work

| Workstream | Must wait for | Can run in parallel with |
|---|---|---|
| Phase 0 baseline | None | Initial documentation and architecture inventory only. |
| Phase 1 canonical event/identity | Phase 0 | Deployment profile inventory and security configuration inventory. |
| Phase 2 durable telemetry | Phase 1 | Installer scaffolding, backup-target design, dashboard telemetry UI. |
| Phase 3 pipeline resilience | Phase 1–2 | Deployment implementation and basic security hardening. |
| Phase 4 GCRF executor completion | Phase 1–3 contracts | Security hardening; operator UI improvements. |
| Phase 5 causal memory | Phase 1–3 | Deployment and data catalog work. |
| Phase 6 detection measurement | Phase 1–3 | GCRF test harness and install work. |
| Phase 7 model lifecycle plumbing | Phase 1 and 6 feature/data contracts | Security key-management interface and persistent volume work. |
| Phase 8 packaging/install | Phase 0 profile inventory; Phase 1 schema/version definition | Phases 2–7 code work, but installer release profile must pin compatible versions. |
| Phase 9 security/privacy | Phase 0 data/config inventory; ongoing from Phase 1 | Most build phases. Legal sign-off is external. |
| Phase 10 DR | Phase 8 deployment manifest + Phase 9 data/keys inventory | Metering dashboard scaffolding. |
| Phase 11 economics | Instrumentation from Phases 2–3 and deployment from Phase 8 | Documentation, product-tier design. |

Do not start a downstream “autonomy expansion” before event identity, delivery, state recovery and independent evidence are reliable.

---

## 6. Global engineering rules for the Cloud execution agent

These are mandatory for every phase and PR.

### Repository and change control

1. Begin at the exact baseline SHA. Re-check the main branch before creating a feature branch; if it moved, compare and rebase the plan rather than overwriting newer work.
2. Never commit directly to `main`. Use one feature branch and one focused PR per workstream or cohesive change.
3. Do not mix unrelated refactors with reliability/security fixes. Keep migrations and API changes isolated and reviewable.
4. Preserve public interfaces unless a migration is explicitly planned. Add compatibility tests before removing a legacy path.
5. Never delete production data, volumes, secrets or keys. No `docker compose down -v`, `--remove-orphans`, destructive database reset or filesystem cleanup outside an ephemeral test environment.
6. Database migrations must be additive, idempotent, ordered and tested against both an empty database and the previous supported schema. Include rollback/recovery procedure.

### Test and evidence rules

7. Every code change includes the smallest unit tests plus relevant integration, fault-injection and end-to-end tests.
8. Tests must use isolated ephemeral resources. Do not run migrations, load tests, destructive recovery or autonomous action tests against the live lab VM or customer environment without a separate explicit operator window and approval.
9. Label all test evidence accurately: mock, unit, local integration, ephemeral compose, simulated lab, physical lab endpoint, independent machine, customer environment. Never describe a mock test as live.
10. Save machine-readable reports under a predictable path such as `artifacts/acceptance/<work-item-id>/` and attach summary logs to the PR. Redact secrets, PII, tokens and customer telemetry.
11. Add regression tests for every discovered defect, including Windows replay duplication, missing exits, PID reuse, sequence gaps, telemetry loss, consumer adapter missing executor and model synthetic fallback.
12. A green CI result cannot hide ignored failures. Any `continue-on-error` security/visual/test result must be surfaced in a summary and explained.
13. Do not lower test coverage thresholds or skip a failing test to get a green build. If a test is obsolete, replace it with a stronger test in the same PR.

### Safety and model restrictions

14. Keep GCRF action mode disabled in production and lab deployments unless an explicitly approved test profile is used on a disposable target.
15. No real endpoint isolation, process termination, data deletion, service-wide restart or key operation from the coding agent.
16. All actions must fail closed when trust, identity, policy, health, checkpoint, precondition or witness is missing or uncertain.
17. GCRF is the only real response/action authority. Legacy Cortex and AutonomousResponse code may emit evidence or recommendations but cannot execute commands.
18. Do not train, promote, sign or reload production models in this plan. CI signing keys must be ephemeral and never trusted by deployment systems.
19. Do not enable GraphSAGE/SNN/FL in a production decision path without later approved training and measured evaluation.

### Quality and documentation

20. Run formatting, lint, type checks where present, unit tests, build, security checks, dependency audit and full CI before requesting merge.
21. Use pinned versions/digests for production images and tools. Record SBOM and release hashes.
22. Update `docs/CAPABILITY_STATUS.md` in the same PR that changes a capability state. Status must describe the evidence level and limitations.
23. Update INSTALL, admin, rollback, backup, restore and incident runbooks with any deployment or operational behaviour change.
24. Every PR must state: problem, root cause, design, changed files, migration/compatibility, tests executed, untested risks, rollout/rollback and updated capability labels.
25. If a phase uncovers a root-cause issue outside the assigned scope, record it in the backlog and block dependent work if it invalidates safety or correctness. Do not silently patch around it.

---

## 7. Release gates

### Gate A — Engineering-complete lab system

Pass only when:
- canonical cross-platform event schema is implemented;
- replay is idempotent end to end;
- telemetry loss is visible for Linux and Windows;
- defined load envelope and queue/drop behaviour are documented;
- pipeline stage failures are contained and observable;
- all GCRF-advertised actions have real executors or are no longer advertised;
- no legacy response path can execute;
- one clean Linux deployment and at least two independent endpoint installs work in an isolated lab;
- current install and operator runbooks reproduce the environment;
- no security scanner failure is misreported as a clean scan.

### Gate B — Supervised design-partner pilot candidate

Pass only when Gate A passes and:
- a customer-specific server install can be performed from the release bundle without undocumented developer files;
- customer dashboard access is TLS-protected and management ports are restricted;
- off-host backup copy and a spare-machine rebuild have been demonstrated;
- tenant isolation, event deletion/retention and support access boundaries are tested;
- alert quality is being measured with labels and a stated sample size; no unmeasured detection-rate claims are made;
- every endpoint isolation requires an authorized human approval;
- GCRF T2 repairs are limited to individually proven, reversible actions on named resources;
- a human operator owns daily alert review, incident escalation and rollback;
- customer privacy terms and data processing arrangements have been reviewed by qualified counsel.

A pilot is a controlled service operated by Ghost Layer, not a claim that customers can self-install or that the product has enterprise HA.

### Gate C — General availability / production-grade decision

Pass only when:
- a 30-day or longer representative pilot produces measured per-platform detection and false-alert metrics with a clear label methodology;
- scale tests support the advertised endpoint/event envelope with acceptable loss, latency and cost;
- independent security testing is complete and critical/high findings are remediated or formally accepted;
- clean install, upgrade, rollback, off-host backup and full rebuild are repeatable and timed;
- required redundancy/failover matches the sold SLA and is fault-tested;
- Windows is supported only if signed clean-machine installer and update paths pass;
- privacy, erasure, retention, residency and breach workflows have legal approval and test evidence;
- customer support, incident response, on-call and SLA processes are operational;
- cost-to-serve and gross margin are measured on actual usage and hosting bills;
- autonomous T2 actions have a documented safety case and an independent evidence trail; T3 remains human-authorized unless a separate review approves otherwise.

No phase completion or CI pass alone grants permission to sell a guarantee. The owner makes the release decision based on all evidence.

---

## 8. External dependencies the Cloud agent cannot manufacture

The coding agent can build integration points and checklists, but cannot complete these without the owner or an external party:

- Authenticode code-signing certificate and identity validation for Windows releases.
- Hardware/managed HSM or KMS service and key-custody approval; SoftHSM is not a hardware HSM.
- A real off-host backup destination and a separate custody location for backup encryption keys.
- Independent penetration test and remediation review.
- Qualified legal review of privacy notice, DPA, breach handling, DPDP roles, retention and residency claims.
- Independent clean machines/endpoints and later customer environments for acceptance.
- Real labelled telemetry and a separately approved future training/evaluation programme.
- Real hosting bills, customer workload profiles and support effort for profitability calculations.

When one is missing, produce the integration, test harness, documented blocker and exact operator action. Do not substitute a mock and mark the requirement complete.

---

## 9. Required output from the Cloud execution agent

For each phase, produce:

1. **Implementation PR(s):** focused diffs, no direct main commits.
2. **Architecture note:** what changed and how data/commands flow now.
3. **Test evidence:** exact commands, environment, test level, counts, outcomes and machine-readable artifact paths.
4. **Failure evidence:** faults injected and recovery/rollback outcomes.
5. **Security review:** new ports, permissions, secrets, dependency changes, threat assumptions and any unresolved finding.
6. **Capability update:** status and evidence level for each changed capability.
7. **Operational docs:** install/upgrade/rollback/backup/restore/troubleshooting updates.
8. **Remaining blockers:** external dependency, owner decision, untested platform or risk.
9. **Gate decision:** `PASS`, `FAIL` or `BLOCKED`, with evidence. Never mark a gate passed by inference.

### Execution start instruction

Start with Phase 0 and deliver the verified backlog and dependency map. Then execute Phases 1–3 before any expansion of autonomy or AI capability. Continue sequentially through the remaining phases, respecting the dependency map. Stop at each release gate for an evidence report; do not deploy to the live lab, connect customer endpoints, enable real GCRF actions, train models or sign/promote models without a separate explicit owner instruction.

**Final success condition:** Ghost IT can observe accurately, remember with correct identity, detect with measured quality, explain decisions from source evidence, perform only policy-permitted reversible repairs, independently verify results, preserve/restore its state after failure, protect customer data, and demonstrate a sustainable cost to serve. That is the engineering definition of the living organism becoming a real product.
