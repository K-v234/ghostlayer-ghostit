# Ghost IT audit fixes: per-finding results

## Phase 1

Tests actually run: gateway `cargo test` (35 passed, incl. new test), agent/sender `cargo test` (all passed), agent/winsidecar `cargo test` (6 passed), standalone rustc test of the new base64 helper (passed), `python3 -m py_compile` on all changed Python, `bash -n` on install.sh, `rustfmt --check` parse on events.rs/protection.rs.
NOT run (cannot build here): agent/rust (libbpf-sys needs libelf/zlib headers), BPF C (no vmlinux.h/bpftool), Windows C++ (no MSVC), pqcrypto (liboqs/pyo3 build fails).

| # | Finding | Result | Files changed | Notes |
|---|---|---|---|---|
| 1 | Open uses flags as fd | FIXED | agent/rust/src/events.rs | fd fallback only for Read/Write. Not compiled. |
| 2 | min_uid never set | FIXED (partly) | agent/rust/src/events.rs | Writes key 0 only when GHOST_MIN_UID is set explicitly; default stays no filter (config.rs default 1000 would change detection coverage: owner decision). Not compiled. |
| 3 | pid/tgid naming | FIXED (doc) | ghost_agent.bpf.c | Comment documents the inverted naming; no behaviour change. |
| 4 | Header comments | FIXED | ghost_agent.bpf.c, events.rs | Comments corrected. |
| 5 | lsm/file_open reports all | FIXED (doc) / NEEDS-OWNER | ghost_agent.bpf.c | Misleading comment and unused `parent` removed; adding a real path filter is a design decision. BPF not compiled. |
| 6 | sendto family check | FIXED | ghost_agent.bpf.c | Only copies sin_addr for AF_INET. BPF not compiled. |
| 7 | TLS dst_ip uninitialised | FIXED | ghost_agent.bpf.c, events.rs | Kernel zero-fills dst_ip; userspace emits "" when it is 0.0.0.0. Real destination capture still not done (needs fd->socket lookup). |
| 8 | Critical blocking send | SKIPPED | | Needs design (back-pressure vs never-drop). |
| 9 | fsync per critical event | SKIPPED | | Performance/design; not measured. |
| 10 | Hard-coded home dir | FIXED | events.rs | Fallback is now /opt/ghostit/ghost_agent.bpf.o. |
| 11 | resolve_fd_path dead | FIXED (doc) | ghost_agent.bpf.c | Marked unused rather than deleting. |
| 12 | fd cache keyed by pid | SKIPPED | | Kernel map redesign; mitigated by is_clean_path. |
| 13 | Blocking subprocess on async | FIXED | agent/rust/src/protection.rs | verify_binary_hash runs in spawn_blocking. Not compiled. |
| 14 | Python code from network data | FIXED | protection.rs | python3 removed; in-process base64 decoder + unit test (tested standalone). |
| 15 | Rekor check not a control | FIXED (partly) | protection.rs | Fixed default log index removed; check skipped unless GHOST_REKOR_LOG_INDEX is a number; still advisory (warn only). Making it enforcing is NEEDS-OWNER. |
| 16 | systemd watchdog health | SKIPPED | | Needs health plumbing from BPF thread/forwarder (design). |
| 17 | Layer 2 self-watch | FIXED (partly) | agent_watchdog.py, protection.rs | Watchdog now re-alerts every 10 min while down and checks a dead PID at startup; protection.rs doc made truthful. Installing agent_watchdog.py and building self_watch.bpf.o are NEEDS-OWNER. |
| 18 | Legacy scripts :9000 | FIXED (doc) | ebpf/python/agent.py, watchdog.py, lkrg_watcher.py | Marked LEGACY. Root README.md line is outside scope. |
| 19 | Cgroup self-exclusion | NEEDS-OWNER | | Needs shipping gen_ignored_cgroups.sh plus a timer in the release. |
| 20 | Control cert name | FIXED | agent-releases/install.sh | Optional GHOST_CONTROL_DOMAIN (validated) written to the unit. bash -n ok. |
| 21 | systemd hardening | FIXED (partly) | install.sh | Added NoNewPrivileges=yes only; ProtectSystem etc. need testing on a live VM (eBPF/pid file paths): NEEDS-OWNER. |
| 22 | Replay window in memory | SKIPPED | | Persistence is a design decision (documented at-least-once). |
| 23 | Huge sequence blinds endpoint | FIXED | gateway/src/main.rs | Rejects seq > 2^62 or a jump > 2^32 (InvalidArgument); new test. gateway tests pass. |
| 24 | Check-then-publish race | FIXED | gateway/src/main.rs | Per-endpoint async lock across check/publish/advance. Tests pass. |
| 25 | Metrics plaintext on 0.0.0.0 | SKIPPED | | Prometheus scrapes ghostit-gateway:9445 across the docker network; default change needs a compose decision (env override exists). |
| 26 | Trust domain hard-coded | FIXED | gateway/src/main.rs | GHOST_GW_TRUST_DOMAIN (default ghostit.local). Tests pass. |
| 27 | README supplemental topic | SKIPPED | | README.md is outside scope. |
| 28 | CRITICAL_TYPES comment | FIXED (doc) | agent/sender/src/mapper.rs | Comment explains the lane/severity routing. |
| 29 | winsidecar fsync on async | FIXED | agent/winsidecar/src/lib.rs | block_in_place on multi-thread runtimes only. Tests pass. |
| 30 | Critical priority overwritten | FIXED | windows-agent/src/etw_provider.cpp | CRITICAL preserved, others stay high; layer set to ETW if unset. Not compiled. |
| 31 | Divergence pending_ growth | FIXED | divergence_detector.cpp | Capped at 4096 (oldest dropped). Not compiled. |
| 32 | stop() ppid worker | FIXED | etw_provider.cpp | Clears flag, notifies cv, joins. Not compiled. |
| 33 | Session restart race | FIXED | etw_provider.cpp | Old processing thread joined before open_session(). Not compiled. |
| 34 | Forwarder blocks forever | FIXED | pipeline_forwarder.cpp | Max 3 connect attempts per call so events reach buffer_to_disk. Not compiled. |
| 35 | Truncated UTF-8 | FIXED | event_serializer.cpp, ghost_windows_service.cpp | dump() with error_handler replace, plus try/catch. Not compiled. |
| 36 | Binary compat claim | FIXED (doc) | ghost_event.h | Comment corrected. |
| 37 | ArrayIndex ULONG_MAX | FIXED | etw_provider.cpp | Set to 0, matching read_property_ulong. Unverified on Windows: NEEDS-OWNER to test FileKey reads. |
| 38 | Stale constants | FIXED | CMakeLists.txt, cmake/version.h.in, ghost_windows_service.cpp | Comments/messages updated; the unused macro kept and marked legacy. |
| 39 | process_hook.c / msi | FIXED (doc) / NEEDS-OWNER | process_hook.c | Marked NOT BUILT. Porting the file and supplying releases/ebpf-for-windows.msi (0 bytes, external binary) need the owner. |
| 40 | pqcrypto flawed | FIXED (doc) / NEEDS-OWNER | pqcrypto/src/kem.rs, hybrid.rs, grpc_interceptor.rs | Caveats documented; KDF transcript binding, FIPS 203 ML-KEM and authenticated key are design changes. Not built here. |
| 41 | STATUS markers | FIXED | windows-agent/src/*, windows-agent/README.md, pqcrypto/src/*.rs, pqcrypto/README.md | 100% / 0% markers replaced with truthful ones. |

## Phase 2

Tests: py_compile OK on all 5 changed .py files. lanes/test_raw_archive_writer.py could not run (pyarrow not installed); no other tests run.

| # | Finding | Result | Files changed | Notes |
|---|---|---|---|---|
| 1 | Event-id collisions | SKIPPED | - | Needs a design decision (shared id allocator / schema). |
| 2 | Duplicates after restart | SKIPPED | - | Needs design (ReplacingMergeTree / persistent dedup, schema change). |
| 3 | Ransomware lane can shed | FIXED | lanes/ransomware_lane.py | setdefault -> forced `GHOST_TOPIC_MAX_LAG=0`. offset_reset=latest left (design). |
| 4 | DuckDB history fallback | SKIPPED | - | Only partly valid; fix needs data/schema decisions and a live Parquet test. |
| 5 | raw_archive_writer host/agent hard-coded | FIXED | lanes/raw_archive_writer.py | Uses event host/agent, falling back to "linux"/"". Existing test expects "linux" for its fixture; not run (pyarrow missing). |
| 6 | Self-exclusion /proc, home paths | SKIPPED | - | Legacy behaviour, needs design. |
| 7 | sys.path growth | FIXED | pipeline/server_v2.py | 36 inserts guarded with "not in path" check. |
| 8 | Per-request store objects | SKIPPED | - | Singleton swap changes state semantics; not testable here. |
| 9 | pipeline/server.py wrong table | FIXED | pipeline/server.py | `ghost_events` -> `events`. Unused detector imports left (instantiated at import; removal is a separate cleanup). |
| 10 | "expired" rolled back | SKIPPED | - | Fix needs commit-before-raise in callers' transaction handling; low impact, not testable without Postgres. |
| 11 | CH migrations no lock | SKIPPED | - | Needs a live ClickHouse and design (IF NOT EXISTS changes migration file). |
| 12 | Retention in two places | SKIPPED | - | Informational, safe. |
| 13 | Unknown-tenant drops / alert_id stripped | SKIPPED | - | Behaviour/design decision. |
| 14 | Default broker redpanda:9092 | NEEDS-OWNER | - | Choose default (9094 + TLS/SASL) or require GHOST_BROKERS. |
| 15 | README "replicated log" | NEEDS-OWNER | - | README.md is outside scope; reword to "single-node log" or add replication. |
| 16 | Fallback tenant customer-test-001 | SKIPPED | - | Design decision. |
| 17 | Heartbeat sig / plaintext TCP | SKIPPED | - | Security-critical; legacy role; needs design. |
| 18 | /metrics, /health unauthenticated; CORS * | SKIPPED | - | Security design decision. |
| 19 | History sorts by raw ts | SKIPPED | - | Needs design (use received_at). |
| 20 | Hard-coded PoC Postgres password | FIXED | migration-poc/docker-compose.kafka-poc.yml, migration-poc/kafka_pg_test.py | Now read from `POC_PG_PASSWORD` (required, no default). Old value no longer in repo files. Old password remains in git history; rotate if reused. |

Also not fixed: duplicate 0008 migration prefix (renaming applied migrations is unsafe).

## Phase 3

Tests: `pytest detectors detection alert-engine model_pipeline inference --continue-on-collection-errors` gives 26 failures/errors both before (original copy) and after my edits, with an identical list. These come from missing deps (psycopg, etc.) and `test_learn.py` env issues, not from my changes. New `detectors/test_fixes_audit3.py`: 4 passed. py_compile ran on every changed .py file.

| # | Finding | Result | Files changed | Notes |
|---|---|---|---|---|
| 1 | B001 collision | FIXED | detection/engine.py, detection/behavioral/engine.py (comment) | Behavioural AI now publishes `BAI001`. Aggregator B001 and its MITRE map are untouched. Dashboards keyed on the old id need updating (NEEDS-OWNER for the consumers). |
| 2 | Most detections not in chains | SKIPPED | - | Needs a MITRE-mapping design decision for each rule. |
| 3 | Window layer `if False` | SKIPPED | - | Deliberate ("until clean baseline"). The root README.md:90 claim is out of scope (NEEDS-OWNER wording). |
| 4 | No severity in alerts | FIXED | detection/engine.py | `send_to_pipeline` adds a `severity:<lvl>` reason, which incident_bridge already parses. |
| 5 | PSI fed dict | FIXED | detection/behavioral/engine.py, cross_entity.py, test | The engine passes an ordered numeric vector. `add_sample` rejects dicts and non-numeric values. Test added. |
| 6 | CADE 80,640 windows | SKIPPED | - | Changing the reference size is a design decision. Memory is now bounded by the entity cap (#7). |
| 7 | Unbounded entity state | FIXED | detection/behavioral/engine.py | Cap of 5000 entities (env `GHOST_BEHAVIORAL_MAX_ENTITIES`), oldest evicted. |
| 8 | Entity ignores machine/tenant | FIXED | detection/behavioral/engine.py | Entity id is `cust:machine:comm:uid` when the event carries them, otherwise `comm:uid`. `detection:*` pseudo-events are no longer learned. Old committed baseline files are stale (see #33). |
| 9 | Baseline written every update | FIXED | detection/behavioral/baseline.py | Save throttled to every 30 s per entity (`GHOST_BASELINE_SAVE_INTERVAL_S`). Dir overridable via `GHOST_BASELINE_DIR`. |
| 10 | path vs file | FIXED | detection/behavioral/features.py, anchors.py | Falls back to `file` when `path` is absent. |
| 11 | Hard-coded 0 features, guessed bytes | SKIPPED | - | Needs auth/session data integration (design). |
| 12 | C10 identity | FIXED | detectors/identity_detector.py, test | Accepts `exec` as well as `process_exec`. Impossible-travel state keyed by (machine_id, uid). |
| 13 | T1110 dead in topic mode | SKIPPED | - | Verdict PARTLY. A second producer (scripts/auth_watcher.py) is outside scope, and supplemental topic carriage is a design change. |
| 14 | Duplicate alerts | SKIPPED | - | Dedup policy is a design decision. |
| 15 | Noisy MITRE patterns | FIXED (partly) | detectors/mitre_gap_detectors.py | The T1055 `/proc/` pattern is narrowed to `/proc/self/mem`. `python3 -c`, `/etc/shadow` and R006 `/nc` left as tuning decisions. |
| 16 | DoH any port | FIXED | detectors/doh_analyzer.py, test | Check 2 and 3 require port 443. History is keyed per (src_ip, dst_ip). |
| 17 | DNS counter never decays | FIXED | detectors/dns_analyzer.py, test | 60 s window per base domain, pruned when over 10k entries. |
| 18 | JA4 DB not in container | FIXED (code) | detectors/ja4_fingerprinter.py | `GHOST_JA4_DB` env override. docker/Dockerfile.detection is out of scope (NEEDS-OWNER: COPY data/ja4_hashes or mount it). |
| 19 | PID-only keys; global EMA | FIXED (C9 only) | detectors/memory_exploit_detector.py | `_procs` keyed by (machine_id, pid). The engine `_pid_comm_cache` is left int-keyed because detection/checkpoint.py and its tests serialise int keys. The global EMA is SKIPPED (design). |
| 20 | C15 EMA noise | SKIPPED | - | Threshold policy and a timer flush are design decisions. |
| 21 | IF pickle, dev path | FIXED (dev path only) | detection/behavioral/isolation_forest.py | The hard-coded developer path is replaced by a repo-relative root. Unsigned pickle is SKIPPED (security-critical, untestable here). |
| 22 | Hybrid PQ verify, key encryption | SKIPPED | - | Security-critical signing logic that I can't safely test. |
| 23 | Expiry thread dies | FIXED | alert-engine/correlator.py | try/except around the loop and each close, with logging. |
| 24 | Incident buckets ignore tenant | NEEDS-OWNER | - | `RawAlert` has no customer_id field, so the bucket key can't include a tenant without a schema change. |
| 25 | Source mapping | SKIPPED | - | Affects confidence weighting (design). |
| 26 | DNA masquerade only logs | SKIPPED | - | Whether it should alert is a design decision. |
| 27 | Default API key / empty secret | FIXED (detection/) | detection/engine.py | The key default is removed (env only, empty if unset). An error is logged if `GHOST_INTERNAL_SECRET` is unset. The old key value must be rotated, and scripts/auth_watcher.py still has it (out of scope, NEEDS-OWNER). |
| 28 | Hygiene | FIXED (mostly) | detection/engine.py, aggregator.py, correlator.py | Duplicate opener removed, `_BG` increments locked, aggregator comments corrected, correlator header says PostgreSQL. Unused `send_to_pipeline(host, port)` args left to avoid an API change. |
| 29 | Log level | FIXED (code) | detection/engine.py | `DEBUG_FETCH_NEW` is now debug-level. The Dockerfile `--log-level DEBUG` is out of scope (NEEDS-OWNER). |
| 30 | FileEntropyMonitor retired API | SKIPPED | - | The default `GHOST_LEGACY_PIPELINE=1` is used consistently by the engine, so changing it is a deployment decision. |
| 31 | Synthetic training | FIXED (partly) | model_pipeline/train.py | `training_metadata.json` now records `data_source` (real / synthetic). The `.sig` model_version is not changed (signing path). |
| 32 | Registry/updater unused | FIXED (doc) | model_pipeline/registry.py | `rollback` docstring now says it only selects an entry and reloads nothing. |
| 33 | Runtime data committed | NEEDS-OWNER | - | Needs `git rm` and a .gitignore entry, which is a lead/root-level action. |
| 34 | Test gaps | SKIPPED | - | An end-to-end engine test needs a full harness. Small regression tests were added in `detectors/test_fixes_audit3.py`. |

## Phase 4

| # | Finding | Result | Files changed | Notes |
|---|---|---|---|---|
| 1 | Contradiction check never fires | SKIPPED | - | Belief formula vs weight caps is a design decision. |
| 2 | Host-level C19 pid vs host_<name> | SKIPPED | - | Fix lives in detection/engine.py and pipeline/server_v2.py, out of scope. |
| 3 | Pillar names vs PILLAR_WEIGHTS | SKIPPED | - | Needs a pillar-naming design decision; touches detection/ (out of scope). |
| 4 | World model placeholder data / child_count | FIXED (child_count part) | causal-engine/world_model.py | Parent child_count now increments only when a new child row is inserted. Checked with a throwaway DuckDB (count stayed 1 after repeated observations). Host/comm placeholder in correlation.py NOT changed: real host/comm are not available there (design). |
| 5 | Governor/contradiction only logged | SKIPPED | - | Actions are retired by design; informational. |
| 6 | Threat Mesh local DuckDB / comm_pattern | SKIPPED | - | Design decision. |
| 7 | Active Deception stores only | SKIPPED | - | Needs endpoint placement design. |
| 8 | Rate limit counts simulated decisions | FIXED | causal-engine/autonomous_response.py | `_recent_action_count` now counts only `executed` rows. test_autonomous_retired.py: 3 passed (after pip install duckdb in the sandbox). |
| 9 | Approved recommendations not applied | SKIPPED | - | Design decision. |
| 10 | Adaptive thresholds not read back | SKIPPED | - | Needs detector integration (out of scope). |
| 11 | Behavioral DNA unbounded | SKIPPED | - | Retention policy is a design decision; detection/engine.py out of scope. |
| 12 | Ransomware rollback | SKIPPED | - | Needs endpoint-side design. |
| 13 | ensemble.py port 9000 / ts | SKIPPED | - | API-key protocol and ts unit choice need a design decision. |
| 14 | graph.py missing edge types | SKIPPED | - | Needs graph-model design; risky untested. |
| 15 | GraphSAGE random / fake PGD | SKIPPED | - | Training work; the status header wording was corrected under #20. |
| 16 | store.py import-time DuckDB / mutable default | FIXED (mutable default only) | causal-engine/store.py | `attrs` now defaults to None and becomes `{}` inside. Import-time singleton left unchanged (callers import it). py_compile OK. |
| 17 | Unreachable self-heal modules | SKIPPED | - | Unreachable today; revival is a design decision. |
| 18 | honeypot tracer not deterministic | FIXED | causal-engine/reporting/honeypot_poison.py | Removed `time.time()` from the hash seed; matches the docstring. py_compile OK. |
| 19 | Telegram token in URL | SKIPPED | - | The Bot API requires the token in the path; module unused. |
| 20 | README 0% / STATUS 100% headers | FIXED | causal-engine/README.md, ensemble.py, models/graphsage.py, models/training/train.py | Headers reworded to say implemented but not validated. |
| 21 | fltrust no norm rescale | FIXED | federated/fltrust.py | Each update is rescaled to the reference norm before aggregation (standard FLTrust). Self-test script runs; py_compile OK. |
| 22 | Expired default signer key-1 | FIXED | gcrf/executor.py, docker-compose.gcrf.yml | Default is now ghost-command-key-2. The code path supports it: `from_env` loads the ML-DSA key via GCRF_COMMAND_MLDSA_KEY_FILE and Signer takes the pq key. Key-2 is a hybrid signer, so deployments must set GCRF_COMMAND_MLDSA_HOST_FILE; otherwise signatures will be rejected. Compose `GCRF_COMMAND_KEY_FILE` must be key-2's private key. Not run: tests need Postgres. |
| 23 | CLI approval relies on typed names | SKIPPED | - | Real identity needs an authentication design. |
| 24 | Recovery approval has no checks | FIXED (partial) | gcrf/store.py | `approve` now refuses an empty or blank name. A "differs from requester" check is not possible because the recovery row has no requester (design). Not run: needs Postgres. |
| 25 | Canary hits tenant-wide | SKIPPED | - | Needs per-endpoint canary attribution design. |
| 26 | Isolation proof self-reported | SKIPPED | - | Design decision. |
| 27 | Hostname mapping | SKIPPED | - | Already refuses ambiguity; design decision. |
| 28 | ConsumerLagAdapter never repairs | SKIPPED | - | Design decision (state classification). |
| 29 | GetTrust unchecked | SKIPPED | - | Informational, by design. |
| 30 | FL needs 49 tenants / bound to 127.0.0.1 | SKIPPED | - | Deployment/privacy design decision. |
| 31 | Local epsilon inf / DP doc claim | FIXED (doc only) | fl/__init__.py | Docstring now says central DP by default, local noise only with a finite epsilon. `epsilon=inf` and sidecar budget 1e9 defaults left unchanged (design). |
| 32 | fl/cli.py label and hard-coded window | FIXED (window only) | fl/features.py, fl/cli.py | Added `features.WINDOW_S = 2`, used as the `windows()` default and in cli. The "synthetic" label stays because `merkle.SOURCES` has no benign-telemetry value (format change). fl/test_core.py and test_features.py: 25 passed. |
| 33 | FL quality on own rule hits | SKIPPED | - | Informational, already stated in the docstring. |

## Test notes
- py_compile OK on all changed Python files.
- Passed: causal-engine/test_autonomous_retired.py (3), fl/test_core.py + fl/test_features.py (25).
- Not run: gcrf/* and control/* tests (psycopg and Postgres are missing here), so the #22 and #24 changes are untested.
- I ran `pip install duckdb` in the sandbox to run the causal-engine tests.
- Out of scope: scripts/drills/trust_drill.sh:19 still falls back to ghost-command-key-1.

## Phase 5

Tests actually run: `python3 -m py_compile` on every changed .py (OK); `pytest deception/canary/test_alerts.py` (6 passed); manual smoke checks of pii_detector, residency_enforcer, CEF/LEEF/Splunk/STIX formatters and orchestrator import (OK); JSON validity of known_issues.json; YAML parse of both compose files. NOT run (cannot here): `deception/honeypots/test_ssh_honeypot.py` (paramiko missing), `db/test_b2.py` and compliance tests (need PostgreSQL + psycopg), any live inotify/Docker/Firecracker behaviour.

| # | Finding | Result | Files changed | Notes |
|---|---|---|---|---|
| 1 | Inotify close flags swapped | FIXED | deception/canary/watcher.py | CLOSE_WRITE=0x08, CLOSE_NOWRITE=0x10; IN_CLOSE_READ kept as alias. Not exercised live. |
| 2 | Deletion never detected | FIXED (partly) | watcher.py | IN_DELETE_SELF added to WATCH_FLAGS. Re-watch after delete/recreate not implemented (needs design). |
| 3 | Several alerts per access | FIXED | deception/canary/server.py | 2 s per-file dedupe (deletion always alerts). |
| 4 | PID race / dead code | FIXED (dead code only) | server.py | Removed unused set and try/pass. PID attribution race and PID-namespace limit are inherent: SKIPPED (needs fanotify/eBPF design). |
| 5 | pid_whitelist unused import | FIXED | server.py | Import removed. |
| 6 | Firecracker path cannot work | SKIPPED | orchestrator.py (docstring + cleanup only) | Needs KVM host, rootfs, tap, API over unix socket. Marked as stub in docstring/status and the orphaned firecracker process is now killed on failure. |
| 7 | gVisor path contradictions / import side effects | FIXED (partly) | orchestrator.py | Removed unused netns creation; shell=True egrep replaced by a Python /proc/cpuinfo read. `--network none` + `-p` contradiction and apply_isolation not wired: NEEDS-OWNER (isolation design). RUNTIME/singleton kept at import (public API). |
| 8 | Camouflage cannot spoof sources | FIXED (partly) | traffic_camouflage.py | Rate<=0 guard; docstring now truthful (no spoofing, random-byte probes, "STATUS 100% / indistinguishable" claims reworded). Protocol-accurate traffic: SKIPPED (design). |
| 9 | Suppressor uses 127.0.0.1 | FIXED | orchestrator.py | `GHOST_HONEYPOT_ENDPOINT_IP` env, default 127.0.0.1. |
| 10 | Committed secrets | FIXED (partly) | honeypots/configs/db.json, orchestrator.py | Hard-coded MYSQL_ROOT_PASSWORD removed; config now lists `env: [MYSQL_ROOT_PASSWORD]` which the gVisor deploy passes through from the host env and fails closed if unset (also fixes `-e` having been placed after the image name). deception/canary/canary_files/* left in place: decoys, deletion is the owner's call (NEEDS-OWNER). |
| 11 | User-specific paths | FIXED (partly) | ghostit-deception-egress.service, docker-compose.canary-registry.yml | Service now /opt/ghostlayer-ghostit/... with comment to override; registry volume uses `${GHOST_CANARY_REGISTRY_PATH:-<old path>}`. Existing dev VM must override the unit path. |
| 12 | Tenant hard-coded | FIXED | docker-compose.canary-registry.yml, docker-compose.honeypot.yml | `${GHOST_DECEPTION_TENANT:-customer-test-001}` (and MACHINE). Default kept for compatibility. |
| 13 | Audit report COMPLIANT by default | FIXED | compliance/audit_report.py | Violations no longer dropped via comm match (untagged ones included); sla_72h_met None when no breaches; data_minimisation labelled ATTESTED_BY_DESIGN. Unused breach_notifier import removed. Not run (needs DB). |
| 14 | Marked notified when email fails | FIXED | compliance/breach_notifier.py, db/test_b2.py | _send_notification returns bool; failed send stays pending and retries; new test test_failed_send_stays_pending (not run). |
| 15 | Email waits until 6 h before deadline | FIXED | breach_notifier.py, db/test_b2.py | Sends on next monitor pass; test_register_and_sla_window updated (not run). |
| 16 | No breach trigger | NEEDS-OWNER | - | Design: what raises a breach (incident confirmation, API route). |
| 17 | Import side effects | FIXED | breach_notifier.py, consent_api.py, erasure_api.py | Module-level singletons now lazy via module `__getattr__`; `from ... import breach_notifier/consent_store/erasure_api` still works. Side effect: monitor thread now starts only on first use (previously accidentally on audit_report import). Not run (needs DB). |
| 18 | Plain SMTP, fixed sender | FIXED | breach_notifier.py | Env: GHOST_SMTP_HOST/PORT/FROM/STARTTLS/USER/PASSWORD; defaults unchanged. Fallback file dir now created. |
| 19 | PII/residency not on current path | SKIPPED | - | Wiring into gateway/detection is outside scope and a design decision. |
| 20 | Residency fail-open / narrow | FIXED (partly) | residency_enforcer.py | Unparseable or global IPv6 now reported as foreign/unverified (loopback/private v6 local, v4-mapped handled); header says logs, not blocks. CIDR list completeness: NEEDS-OWNER. |
| 21 | PII regexes loose | FIXED | pii_detector.py | Aadhaar first digit 2-9; passport `[A-PR-WY][1-9]\d{6}`; "/proc/" narrowed to /proc/kcore and /environ; sensitive-path hits no longer redact `file` (only PII-pattern hits). |
| 22 | Consent not enforced / no revoke endpoint | NEEDS-OWNER | - | Revoke route and enforcement live in dashboard/api/server.py (out of scope). |
| 23 | Erasure gaps | SKIPPED | - | Documented and accurate; informational. |
| 24 | FP tracker broken | FIXED (partly) | fp_tracker/daily_log.py, daily_log/README.md | URL (`GHOST_FP_ALERTS_URL`), limit, secret (`GHOST_INTERNAL_SECRET`, sudo fallback) configurable; `capped` flag + warning when count hits limit; errors go to stderr and exit 1; README start date corrected. Correct current endpoint and past fp_log.json data: NEEDS-OWNER. |
| 25 | SIEM exporter weaknesses | FIXED (partly) | integrations/siem/siem_exporter.py | X-Internal-Auth from GHOST_INTERNAL_SECRET; pipeline default via GHOST_PIPELINE_API; optional `--state-file` persists max id; `--siem-host` required only for non-splunk. Syslog TLS and service unit: SKIPPED (new feature). |
| 26 | Formatter edge cases | FIXED | cef_formatter.py, leef_formatter.py, splunk_cim_formatter.py | None-safe file/comm; CEF/LEEF escape newlines; PID moved to `spid`/`pid`/`process_id` instead of user fields (`usrName`, `user` removed: downstream field change). |
| 27 | STIX pattern injection | FIXED | integrations/threat_intel/stix_formatter.py | `_stix_escape` for file/daddr/comm. Custom `x-ghostit` fallback left (valid custom object). |
| 28 | known_issues.json | FIXED (partly) | fp_tracker/known_issues.json, deception/mtd/README.md | Duplicate entry removed; WireGuard "fully code-complete AND tested" corrected; pipeline-host note added; MTD README status made truthful. |
| 29 | redteam_v1.json | SKIPPED | - | Historical test record; stale "expected" text needs the tester to confirm which gaps were fixed. |
| 30 | READMEs disagree | FIXED | deception/honeypots/README.md, orchestrator.py header, deception/mtd/README.md | Status lines now match code. |

playbooks/: no findings in scope; untouched.

Memory notes for main session: none new.

## Phase 6
| # | Finding | Result | Files changed | Notes |
|---|---|---|---|---|
| 1 | v2 alerts/stream skip in-CH tenant filter | FIXED | dashboard/api/ghostcore.py, test_access.py, test_ghostcore.py | fetch_alerts now gets the tenant; test fakes accept the 2nd arg (those tests not run: fastapi missing) |
| 2 | Pagination capped at one 500 fetch / 24h | SKIPPED | - | needs design decision (keyset paging, retention window) |
| 3 | bulk-action stub | FIXED | dashboard/api/server.py | now reports status "not_executed" with reason instead of "applied" (wire value change; no UI consumer found) |
| 4 | Investigate id mismatch / encoding | FIXED (encoding) / NEEDS-OWNER (id) | command/src/features/investigation/Investigation.tsx | incident id URL-encoded; whether PG alert_id equals CH id needs owner |
| 5 | Operators see 403 screens | FIXED | command/src/app/Shell.tsx | Deception and Neuromorphic marked tenantOnly; no node_modules, UI tests not run |
| 6 | Healing overview global breakers/capsules | FIXED | dashboard/api/ghostcore.py | tenants see only capsules used in their own recoveries |
| 7 | Deception single-tenant via env | SKIPPED | - | needs per-tenant registry design |
| 8 | Machine-id cap/silent drop | FIXED | dashboard/api/safe_input.py | warning logged on cap/drop; cap unchanged |
| 9 | Session file perms/silent errors | FIXED | dashboard/api/server.py | file created 0600, chmod, save error logged |
| 10 | Sessions in-process; expired counted | FIXED (expired count) / SKIPPED (multi-process) | dashboard/api/server.py | expired pruned before /api/stats; shared store needs design |
| 11 | CORS all origins | FIXED | dashboard/api/server.py | GHOST_CORS_ORIGINS env list; default stays "*" to keep behaviour |
| 12 | Internal errors to client | FIXED | dashboard/api/server.py | generic messages, details logged |
| 13 | No login rate limit; "admin" prefill | FIXED (prefill) / SKIPPED (rate limit) | command/src/features/auth/Login.tsx | lockout exists in identity.authenticate; API rate limit needs design |
| 14 | consent 500 on missing keys | FIXED | dashboard/api/server.py | returns 400 listing missing fields |
| 15 | Grafana log write failure returns 200 | SKIPPED | - | alerts still logged via log.warning; response semantics a design choice |
| 16 | Caret dependency ranges | SKIPPED | - | README uses npm ci with lockfile; not a defect |

Tests: py_compile OK on server.py, ghostcore.py, safe_input.py, test_access.py, test_ghostcore.py. pytest of test_safe_input.py and test_ch_source.py: see run (test_access/test_ghostcore not runnable, fastapi not installed).

## Phase 7

| # | Finding | Result | Files changed | Notes |
|---|---|---|---|---|
| 1 | Hard-coded API key and IP | FIXED | scripts/auth_watcher.py, tests/mitre_simulation.py, tests/tight_poll_test.py | Defaults removed; GHOST_PIPELINE_HOST and GHOST_API_KEY now required, startup exits with a clear error if unset (run verified: exit 1 with message). Tests use GHOST_PIPELINE_URL (default 127.0.0.1:8000). Key still in git history and must be rotated by the owner (NEEDS-OWNER). py_compile OK. |
| 2 | Overlay sprawl | SKIPPED | - | Design decision (fold hot-mounts into images). |
| 3 | :latest tags, unpinned trivy | SKIPPED (partly) | scripts/patch_images_os.sh | Trivy image now overridable via TRIVY_IMAGE; no digest pinned (needs a known digest). Rest needs design. bash -n OK. |
| 4 | Replicator image not built | SKIPPED | - | Needs a build/tag decision. |
| 5 | backup.sh volume name | FIXED | scripts/backup.sh | Volume path corrected to ghostlayer-ghostit_ghostit-data; backup dir overridable via GHOSTIT_BACKUP_DIR. bash -n OK. |
| 6 | Container counts | FIXED | scripts/failure_injection.sh, docs/runbooks/pipeline-health.md, docs/runbooks/reboot-and-recovery.md | All aligned to 23 (list has 23 entries). |
| 7 | Prometheus targets | FIXED | docs/runbooks/pipeline-health.md | seven -> nine. |
| 8 | Alert count | FIXED | docs/ADMIN_GUIDE.md | 35 -> 40 (check_runbooks.py: 40/40). |
| 9 | Backup/tenant contradictions | FIXED | docs/ADMIN_GUIDE.md | Backup and deactivate wording now consistent with backup-restore.md and tenant_deactivate.sh. |
| 10 | Stale expected-containers note | FIXED | docs/DECEPTION_ISOLATION.md | |
| 11 | Certificates runbook | FIXED | docs/runbooks/certificates.md, docs/ADMIN_GUIDE.md | FL rotation script documented; broker rotation via kafka_tls_rotate.sh. |
| 12 | Old pipeline leftovers | SKIPPED | - | Needs verification on a live stack. |
| 13 | Ports on all interfaces | SKIPPED | - | Design decision. |
| 14 | Open broker listener | SKIPPED | - | Design decision. |
| 15 | Hard-coded tenant/host values | SKIPPED | - | Wide refactor, design decision. |
| 16 | nonroot overlays disagree | FIXED | docker-compose.nonroot.yml | Comment corrected (sidestores moves in nonroot-core). |
| 17 | tests/ broken | FIXED (partly) | tests/soak_monitor.sh, tests/perf_benchmark.py | DATE/LOG now set; pgrep name ghost-agent. SKIPPED: chaos_test.py (needs correct service decision), tight_poll_test.py ~/.bashrc write (that is the test's trigger), regression_suite.py sudo read, CI wiring. bash -n / py_compile OK. |
| 18 | Weak model CI check | SKIPPED | - | .github/workflows change needs owner review of model path; not testable here. |
| 19 | Cosign identity | FIXED | docs/customer-verification.md | Uses --certificate-identity-regexp with @refs/tags/ suffix. Not tested against a real release. |
| 20 | PG table retention | SKIPPED | - | Policy decision. |
| 21 | GCRF human unseal | SKIPPED | - | By design, not a defect. |
| 22 | Dockerfile pinning | SKIPPED | - | Needs rebuild/network. |
| 23 | Stale script comments | FIXED | scripts/validation/start_agent3.sh, scripts/drills/gcrf_drill4.sh | |
| 24 | Broker cert lifetime | FIXED | docs/KAFKA_TLS_ROTATION.md | Doc states 365 d (pki.sh) vs 730 d default (rotate script). |

Tests: tests/ are live-stack scripts; `pytest -x tests` fails immediately on a network call (no stack here), so no test suite passed. Verified instead: py_compile on changed Python, bash -n on changed shell, check_runbooks.py (40/40), auth_watcher fail-closed run.

## Status update, 24 Dec 2026 (DOC-04): owner-pending items re-checked against the code

Only the items below changed state. Every other NEEDS-OWNER line above is still open; each is a design or release decision, not a code gap.

| Earlier item | State now | Evidence |
|---|---|---|
| Detection #18 JA4 DB not in container | STILL OPEN | `data/` is in .dockerignore, so it cannot be copied into the image; mount data/ja4_hashes and set GHOST_JA4_DB in a compose overlay |
| Detection #29 Dockerfile `--log-level DEBUG` | FIXED | the image now starts with INFO; use a compose `command` override to debug |
| Detection #27 old default key | key revoked; value remains only in git history (history deliberately not rewritten) | |
| #33 runtime data committed | PARTLY FIXED | data/baselines untracked (PR #81); data/models, model_keys and ja4_hashes stay tracked on purpose (shipped content) |
| README "replicated log" | FIXED | wording now says single node in the lab |
| Detection #24 incident buckets ignore tenant | still open | needs a RawAlert schema change |
| Pid-keyed detector state across endpoints | FIXED | detection/engine.py `_scope`, identity and memory-exploit detectors, tests in detection/test_scoped_state.py |
