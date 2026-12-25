# Phase 0: dependency graph and prioritized backlog

Generated from `WORK_ITEMS.yml` (validate with `python3 scripts/production_readiness/validate_work_items.py`). 58 items; every dependency points to the same or an earlier phase and there is no cycle.

## Longest dependency chain (10 items)

`WI-P0-01` -> `WI-ID-01` -> `WI-ID-02` -> `WI-DL-01` -> `WI-PL-01` -> `WI-PL-02` -> `WI-PL-04` -> `WI-GC-01` -> `WI-GC-02` -> `WI-GC-03`

## Graph (item level)

```mermaid
flowchart LR
  WI_P0_01 --> WI_ID_01
  WI_ID_01 --> WI_ID_02
  WI_ID_01 --> WI_ID_03
  WI_ID_01 --> WI_ID_04
  WI_ID_01 --> WI_ID_05
  WI_ID_01 --> WI_ID_06
  WI_ID_02 --> WI_DL_01
  WI_ID_05 --> WI_DL_01
  WI_ID_03 --> WI_DL_02
  WI_ID_01 --> WI_DL_03
  WI_ID_02 --> WI_DL_04
  WI_DL_04 --> WI_DL_05
  WI_ID_03 --> WI_DL_06
  WI_ID_04 --> WI_DL_07
  WI_DL_01 --> WI_DL_08
  WI_ID_01 --> WI_DL_09
  WI_DL_01 --> WI_PL_01
  WI_PL_01 --> WI_PL_02
  WI_PL_01 --> WI_PL_03
  WI_PL_02 --> WI_PL_04
  WI_PL_04 --> WI_GC_01
  WI_GC_01 --> WI_GC_02
  WI_GC_02 --> WI_GC_03
  WI_GC_01 --> WI_GC_04
  WI_GC_01 --> WI_GC_05
  WI_GC_01 --> WI_GC_06
  WI_GC_02 --> WI_GC_07
  WI_ID_03 --> WI_CA_01
  WI_CA_01 --> WI_CA_02
  WI_DL_01 --> WI_CA_02
  WI_CA_02 --> WI_CA_03
  WI_GC_06 --> WI_CA_03
  WI_DL_07 --> WI_DE_01
  WI_DL_09 --> WI_DE_02
  WI_DE_02 --> WI_DE_03
  WI_DE_02 --> WI_DE_04
  WI_DE_01 --> WI_ML_01
  WI_ML_01 --> WI_ML_02
  WI_P0_01 --> WI_IN_01
  WI_IN_01 --> WI_IN_02
  WI_IN_01 --> WI_IN_03
  WI_IN_02 --> WI_IN_04
  WI_ID_03 --> WI_IN_05
  WI_IN_05 --> WI_IN_06
  WI_P0_01 --> WI_SEC_01
  WI_SEC_01 --> WI_SEC_02
  WI_IN_01 --> WI_SEC_03
  WI_SEC_03 --> WI_SEC_04
  WI_SEC_03 --> WI_SEC_05
  WI_P0_01 --> WI_PR_01
  WI_PR_01 --> WI_PR_02
  WI_CA_02 --> WI_PR_02
  WI_PR_01 --> WI_PR_03
  WI_PR_01 --> WI_PR_04
  WI_IN_01 --> WI_DR_01
  WI_PR_01 --> WI_DR_01
  WI_DR_01 --> WI_DR_02
  WI_DR_02 --> WI_DR_03
  WI_IN_02 --> WI_DR_03
  WI_PL_04 --> WI_DR_04
  WI_DR_03 --> WI_DR_04
  WI_DL_08 --> WI_EC_01
  WI_EC_01 --> WI_EC_02
  WI_DL_04 --> WI_EC_02
  WI_EC_02 --> WI_EC_03
```

## Backlog by priority (critical first, then phase)

| ID | Phase | Severity | Area | Title | Depends on | Blocked by (owner/external) |
|---|---|---|---|---|---|---|
| WI-ID-01 | 1 | critical | agent+gateway | Canonical event envelope v1 (schema, event_id from endpoint+boot+source sequence+sensor) | WI-P0-01 |  |
| WI-ID-02 | 1 | critical | agent | Persist/recover source sequence across restarts, same IDs on outbox replay | WI-ID-01 |  |
| WI-ID-03 | 1 | critical | windows | Windows event ids and ProcessStartKey process-instance key; link exits | WI-ID-01 | needs lab PC window for live proof |
| WI-DL-01 | 2 | critical | platform | End-to-end idempotency on event_id (gateway, storage writers, alerts, incidents), durable dedupe state | WI-ID-02, WI-ID-05 |  |
| WI-DL-02 | 2 | critical | windows | Investigate 3 of 400 missing process exits, per-event reconciliation report | WI-ID-03 | live reproduction needs lab PC |
| WI-DL-03 | 2 | critical | windows | Windows ETW loss counters to the durable central lane (delta, reset, wrap, quiet period) | WI-ID-01 | live proof needs lab PC |
| WI-DL-04 | 2 | critical | agent | Linux standard-lane backpressure: queue budgets, drop reasons, load curves | WI-ID-02 | needs a disposable Linux host, not the lab VM |
| WI-GC-01 | 4 | critical | gcrf | Central ActionRegistry; advertise only actions with executor, preconditions, rollback, tests | WI-PL-04 |  |
| WI-GC-02 | 4 | critical | gcrf | Fix ConsumerLagAdapter: implement or remove restart_consumer, pause_deep_lane, replay_from_committed | WI-GC-01 |  |
| WI-GC-04 | 4 | critical | gcrf+causal | One action authority: sidestores must not use the retired engine; decision.py recommends only | WI-GC-01 |  |
| WI-DE-01 | 6 | critical | detection | Feature contract audit (17 features), tag estimates | WI-DL-07 |  |
| WI-DE-02 | 6 | critical | detection | Labelled replay corpus and ATT&CK validation harness for claimed techniques | WI-DL-09 | needs licensed labelled telemetry for breadth |
| WI-IN-01 | 8 | critical | deploy | Deployment profiles and a versioned manifest; validator and dry-run plan (dev, pilot-single-node, production) | WI-P0-01 |  |
| WI-IN-02 | 8 | critical | deploy | ghostit-server install|status|upgrade|rollback|backup|restore|uninstall; start.sh becomes a wrapper | WI-IN-01 | needs a disposable clean Linux machine |
| WI-IN-03 | 8 | critical | deploy | TLS reverse proxy for dashboard; 9444 private by default; gateway restricted; firewall dry-run and rollback | WI-IN-01 | needs a second network host |
| WI-PR-01 | 9 | critical | data | Data catalog for every store (purpose, tenant key, sensitivity, retention, erasure) | WI-P0-01 |  |
| WI-PR-02 | 9 | critical | data | Durable per-store erasure workflow with evidence; retention for fl_, gcrf_, outcomes, DuckDB, topics, object versions | WI-PR-01, WI-CA-02 |  |
| WI-SEC-01 | 9 | critical | ci | Security scanners: pinned and verified tools, SARIF output, tool failure separated from clean result, block new critical/high | WI-P0-01 |  |
| WI-DR-01 | 10 | critical | ops | Source-of-truth map and recovery order; RPO/RTO targets (unpublished until measured) | WI-IN-01, WI-PR-01 |  |
| WI-DR-02 | 10 | critical | ops | Off-host encrypted copy for Postgres, archive, ClickHouse path, replay state, GCRF state, config, model registry | WI-DR-01 | BLOCKED: owner must choose a second host or object store and key custody |
| WI-DR-03 | 10 | critical | ops | Full spare-VM rebuild from release manifest and off-host data; measured RTO/RPO | WI-DR-02, WI-IN-02 | needs a spare VM |
| WI-P0-01 | 0 | high | docs | Phase 0 baseline, matrices, backlog | - |  |
| WI-ID-04 | 1 | high | contract | Linux and Windows event-name mapping layer, original_type kept | WI-ID-01 |  |
| WI-ID-05 | 1 | high | gateway | Tenant/endpoint mismatch quarantined, not stored under wrong tenant | WI-ID-01 |  |
| WI-DL-05 | 2 | high | agent | Loss reports cannot be starved by overload (own durable lane) | WI-DL-04 |  |
| WI-DL-06 | 2 | high | windows+agent | Explain net_connect ppid == pid (159/1032) with trace fixtures | WI-ID-03 |  |
| WI-DL-07 | 2 | high | detection | Verify behavioural feature mapping; real auth_failure_rate; real byte counters or mark unavailable | WI-ID-04 |  |
| WI-PL-01 | 3 | high | detection | Split detection/engine.py loop into named stages with contracts | WI-DL-01 |  |
| WI-PL-02 | 3 | high | detection | Exception isolation, quarantine, bounded retry with jitter, poison-event handling, replay command keeping ids | WI-PL-01 |  |
| WI-PL-03 | 3 | high | platform | Offsets/checkpoints advance only after durable success; restart at every commit boundary | WI-PL-01 |  |
| WI-PL-04 | 3 | high | platform | Readiness/liveness for every service; tenant-safe metrics and alerts | WI-PL-02 |  |
| WI-GC-03 | 4 | high | gcrf | Remaining adapters in order: collector, stateless worker restart, consumer recovery, archive retry, agent self-watch repair, bounded storage pressure | WI-GC-02 | live tests need a disposable lab target and owner window |
| WI-GC-05 | 4 | high | gcrf | Global, tenant and resource kill switches; unreadable trust or missing key forces observation only | WI-GC-01 |  |
| WI-GC-06 | 4 | high | gcrf | Operator-configured criticality and ownership; unknown means no T2 | WI-GC-01 |  |
| WI-CA-01 | 5 | high | causal | Entity key tenant+endpoint+boot+process-instance; remove bare pid keys | WI-ID-03 |  |
| WI-CA-02 | 5 | high | causal | Edge provenance, TTL/compaction, durable replay-safe checkpoints, tenant erasure of graph state | WI-CA-01, WI-DL-01 |  |
| WI-DE-03 | 6 | high | detection | Label store with provenance and metrics with denominators and intervals | WI-DE-02 |  |
| WI-ML-01 | 7 | high | model | Single lifecycle (learn.py); guard or remove train.py synthetic-sign path | WI-DE-01 |  |
| WI-ML-02 | 7 | high | model | Model registry and highest-version state on a persistent volume; manifest fields; both signatures verified; real rollback | WI-ML-01 |  |
| WI-IN-04 | 8 | high | agent | Signed Linux release bundle, install/upgrade/rollback on second and third independent machines | WI-IN-02 | needs physical or separate VMs |
| WI-IN-05 | 8 | high | windows | Reproducible Windows package pipeline, installer, enrol, uninstall, upgrade | WI-ID-03 | needs clean Windows machines |
| WI-IN-06 | 8 | high | windows | Authenticode signing integration; unsigned dev package clearly marked | WI-IN-05 | BLOCKED: owner must provide an Authenticode certificate |
| WI-PR-03 | 9 | high | data | Cross-tenant read/write test suite; residency labelled advisory | WI-PR-01 |  |
| WI-PR-04 | 9 | high | legal | Privacy notice and DPA completion; breach automation stays off | WI-PR-01 | BLOCKED: qualified counsel review is an owner action |
| WI-SEC-02 | 9 | high | repo | Enable Dependabot alerts (owner switch), full-history secret scan, SBOMs and image digests | WI-SEC-01 | Dependabot alerts switch needs the repository owner |
| WI-SEC-03 | 9 | high | security | Secure-by-default config review of all profiles (ports, privilege, mounts, CORS) | WI-IN-01 |  |
| WI-SEC-04 | 9 | high | security | KMS/HSM provider interface; SoftHSM labelled dev only; PQ transport threat-model doc | WI-SEC-03 | BLOCKED for hardware proof: owner must provision a managed KMS or HSM |
| WI-SEC-05 | 9 | high | security | External penetration-test scope and remediation tracker | WI-SEC-03 | BLOCKED: owner must engage an independent tester |
| WI-DR-04 | 10 | high | ops | Fault injection: broker, Postgres, ClickHouse, object store, disk full, cert expiry, clock skew, key loss | WI-PL-04, WI-DR-03 |  |
| WI-EC-01 | 11 | high | platform | Tenant and infrastructure metering; cost-to-serve report | WI-DL-08 |  |
| WI-EC-02 | 11 | high | bench | Benchmark at 5, 20, 50, 100, 500 endpoint cohorts; service limits and quotas | WI-EC-01, WI-DL-04 | needs real or synthetic load hosts and billing data |
| WI-ID-06 | 1 | medium | contract | Schema compatibility rules and prior-version fixtures | WI-ID-01 |  |
| WI-DL-08 | 2 | medium | platform | Sequence-gap, duplicate-rate, last-event-age, sensor-health metrics and dashboard | WI-DL-01 |  |
| WI-DL-09 | 2 | medium | tests | Integrity-protected replay corpus with expected ids | WI-ID-01 |  |
| WI-GC-07 | 4 | medium | gcrf | Dry-run previews and operator explanations | WI-GC-02 |  |
| WI-CA-03 | 5 | medium | causal | Service/dependency context and explainability payloads | WI-CA-02, WI-GC-06 |  |
| WI-DE-04 | 6 | medium | detection | Regression fixtures required for every rule change (CI check) | WI-DE-02 |  |
| WI-EC-03 | 11 | medium | product | Customer operations, tiers and entitlements (never disable protection on billing failure) | WI-EC-02 | BLOCKED for pricing: needs real hosting bills |

## External blockers (owner actions)

- **WI-ID-03**: needs lab PC window for live proof
- **WI-DL-02**: live reproduction needs lab PC
- **WI-DL-03**: live proof needs lab PC
- **WI-DL-04**: needs a disposable Linux host, not the lab VM
- **WI-GC-03**: live tests need a disposable lab target and owner window
- **WI-DE-02**: needs licensed labelled telemetry for breadth
- **WI-IN-02**: needs a disposable clean Linux machine
- **WI-IN-03**: needs a second network host
- **WI-IN-04**: needs physical or separate VMs
- **WI-IN-05**: needs clean Windows machines
- **WI-IN-06**: BLOCKED: owner must provide an Authenticode certificate
- **WI-SEC-02**: Dependabot alerts switch needs the repository owner
- **WI-SEC-04**: BLOCKED for hardware proof: owner must provision a managed KMS or HSM
- **WI-SEC-05**: BLOCKED: owner must engage an independent tester
- **WI-PR-04**: BLOCKED: qualified counsel review is an owner action
- **WI-DR-02**: BLOCKED: owner must choose a second host or object store and key custody
- **WI-DR-03**: needs a spare VM
- **WI-EC-02**: needs real or synthetic load hosts and billing data
- **WI-EC-03**: BLOCKED for pricing: needs real hosting bills

## Gate A status at baseline

| Gate A condition | Status |
|---|---|
| canonical cross-platform event schema | FAIL (WI-ID-01..06 open) |
| replay idempotent end to end | FAIL (WI-DL-01) |
| loss visible for Linux and Windows | FAIL: Linux lab-verified, Windows not built (WI-DL-03) |
| load envelope and drop behaviour documented | FAIL (WI-DL-04) |
| pipeline stage failures contained and observable | FAIL (WI-PL-01..04) |
| every GCRF-advertised action has an executor or is not advertised | FAIL (WI-GC-02) |
| no legacy response path can execute | PARTLY: executor refuses; sidestores still imports it (WI-GC-04) |
| clean Linux deployment and two independent endpoint installs | FAIL (WI-IN-02, WI-IN-04) |
| runbooks reproduce the environment | FAIL: server install never done on a clean machine |
| no scanner failure reported as clean | FAIL: advisory `continue-on-error` (WI-SEC-01) |

**Gate A: FAIL at baseline. Gates B and C are not assessed.** Nothing is inferred from code existence or a green CI run.
