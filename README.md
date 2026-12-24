# Ghost IT

**An autonomous digital immune system for endpoints: a Linux eBPF agent, a durable telemetry pipeline, layered detection, deception, and signed, bounded self-healing.**
Built by **Ghost Layer Technologies**, Chennai, India, for Indian small and mid-sized enterprises, with DPDP compliance built in.

## What it does

1. An **eBPF agent** (Rust userspace, C kernel probes) watches processes, files, sockets and kernel integrity on the endpoint.
2. Events are written to a **durable, sequence-indexed outbox** and delivered over **mutual-TLS gRPC** to a **gateway**. The gateway acknowledges only after the broker confirms the write.
3. A **log (Redpanda; a single node in the lab, replication is a deployment choice)** feeds independent consumers ("lanes"): storage, a ransomware lane that never sheds load, raw Parquet archive, alert enrichment.
4. A **detection engine** applies deterministic rules, behavioural models and dedicated detectors. A separate **decision layer** (never the detectors) chooses the response.
5. A **control plane** sends **signed, expiring, idempotent commands** back to agents. **GCRF** performs bounded, reversible self-healing with proof-carrying "capsules".
6. **Deception** (canaries, honeypots, moving-target defence) and a **React operator console** ("Ghost Command") sit on top.

## Architecture

```
 ENDPOINT                              SERVER (Docker Compose, one host in the lab)
 ────────                              ───────────────────────────────────────────────────────────────────────
 eBPF probes (agent/ebpf)
   │
   ▼                                   gateway (Rust, gRPC)  ── mTLS, hybrid X25519MLKEM768, OTel spans (opt-in)
 Rust agent (agent/rust)               Ingest.SendBatch: identity from the certificate, dedupe, durable ack
   critical lane ─► fsynced outbox ──►        │ acks only after the broker confirms
   standard lane ─► bounded queue             ▼
   (agent/sender)                      Redpanda (TLS + SASL listener :9094, per-service ACLs)
        ▲                                ghost.events.v2 · ghost.events.critical.v2 · ghost.alerts.v1
        │ signed, expiring commands      ghost.events.supplemental.v1 (/tmp and /dev/shm file opens)
        │                                      │
        │      ┌───────────────┬───────────────┼────────────────┬───────────────────┐
        │      ▼               ▼               ▼                ▼                   ▼
        │  storage lane   ransomware lane  archive writers  alert enricher    detection engine
        │  (ClickHouse +  (C15, never      (raw + alert     (async, adds        rules · behavioural AI
        │   PostgreSQL)    sheds)           Parquet, 90 d /   context)           · detectors (C9/10/14/20)
        │                                   365 d retention)                      │ reads the topics only
        │                                          │                              ▼
        │                                     object store               alerts ─► ghost.alerts.v1
        │                                                                          │
 control plane (control) ◄── GCRF (gcrf)         sidestores (DuckDB side stores:   ▼
   CheckIn / PollCommands /     signed capsules,   Cortex, behavioural DNA,   dashboard API ─► Ghost Command UI
   ReportResult / GetTrust      bounded healing     thresholds, replay, response,
                                                    threat mesh) ◄── dashboard API proxy, alert enricher
 Observability: Prometheus · Grafana · Tempo (OTLP/HTTP)         Federated learning (fl) over mTLS gRPC :9445
```

Note: the old `pipeline` ingest service (DuckDB, TCP :9000) was retired on 11 Dec 2026. Nothing in the path above uses it.

Key properties, all stated in the code:
- **At-least-once delivery.** Consumers deduplicate on `event_id`; the gateway also drops events whose per-endpoint sequence is not new.
- **Two agent lanes.** Critical events (e.g. exec) go to the fsynced outbox and are never dropped. Standard events use a bounded queue; drops are counted and logged.
- **Identity from the certificate.** The gateway derives tenant and endpoint from the client certificate, not from the payload.
- **Detectors observe, a separate layer decides.** See `docs/PRINCIPLES.md`.

## Repository map

| Path | What it is |
|---|---|
| `agent/ebpf` | eBPF C probes (`ghost_agent.bpf.c`), self-watch probe, legacy Python forwarder and scorer |
| `agent/rust` | Agent daemon: ring-buffer reader, coalescer, per-process rate limiter, self-protection |
| `agent/sender` | Durable outbox + mTLS gRPC delivery with exponential backoff |
| `agent/control` | Agent-side command channel: signature check first, replay protection, bounded idempotent actions |
| `agent/winsidecar`, `windows-agent` | Windows collector (C++ ETW + eBPF-for-Windows hook) and the Rust sidecar that forwards it |
| `gateway` | Rust gRPC gateway (`Ingest.SendBatch`): validation, identity, replay protection, publish to the log |
| `lanes` | Broker consumers: storage, ransomware, archive writers, alert enricher and forwarder |
| `detection` | Detection engine, deterministic rules, behavioural AI (C2), ransomware detectors (C15), chain tracker, MITRE mapping |
| `detectors` | C9, C10, C14, C20 detectors: memory/exploit, identity, DNS/DoH/JA4/LOLBin, exfiltration, ransomware events |
| `causal-engine` | Provenance graph, decision and risk layers, graduated autonomous response, reporting, self-heal, GraphSAGE code |
| `alert-engine` | Alert correlation (15-min fast and 4-hour APT windows), incidents, MITRE mapping, weights |
| `control` | Command-channel service (gRPC `Control`), signing, operator CLI, trust-file tool, tenant-attributed liveness incidents |
| `gcrf` | Ghost Causal Recovery Fabric: eight-stage recovery transaction, capsules, governor against abuse |
| `trust`, `pqcrypto`, `inference` | Hybrid Ed25519 + ML-DSA-65 signing, sealed key store, KMS/HSM client, Rust hybrid KEM, signed ONNX model runtime |
| `fl`, `federated` | Federated learning: FLTrust aggregation, differential privacy, Merkle-signed reference data, signed rounds over mTLS gRPC |
| `snn`, `model_pipeline` | Spiking-network shadow evaluation against conventional baselines; model training, registry and updater |
| `deception` | Canary server and tokens, SSH honeypot, network isolation, moving-target rotation and decoy identity |
| `compliance`, `db` | DPDP consent, breach notification (72 h), residency checks, PII flags, two-person erasure; PostgreSQL and ClickHouse access and migrations |
| `pipeline` | `server_v2.py`, which now runs only in the `sidestores` role (the DuckDB side stores); the original ingestion service was retired on 11 Dec 2026. Image: `docker/Dockerfile.sidestores` |
| `dashboard/api` | FastAPI backend ("Ghost Core"): tenant-scoped, role-based, SSE live feed |
| `dashboard/command` | **Ghost Command**: TypeScript/Vite operator console (investigation graph, deception, trust, erasure approvals, neuromorphic evidence) |
| `observability` | Prometheus, Grafana, Tempo, a read-only service exporter |
| `integrations`, `playbooks` | SIEM export (CEF, LEEF, Splunk CIM), STIX 2.1 export, incident playbooks |
| `scripts` | Operations (backup, PKI, key unsealing, archive replication and pruning, regression check for the kernel issue) |
| `scripts/validation` | Lab harnesses for labelled-workload detection checks and the load test (see its README) |
| `docker`, `docker-compose*.yml` | Dockerfiles and one base file plus many overlay files |
| `docs` | Principles, technical-debt register, disaster recovery, customer binary-verification guide |
| `releases`, `agent-releases` | Prebuilt Windows artefacts and the agent installer script |

## Detection coverage

- **Deterministic rules (`detection/rules.py`)**: R001 canary token triggered, R002 shadow-file access, R003 reverse-shell connection, R004 interpreter outbound connection, R005 shell network activity, R006 attacker tool executed, R007 log deletion, R008 download to temp, R009 credential reconnaissance, R010 download and execute, R011 sensitive-file enumeration, R012 reverse-shell tool connection, R014 shell reading a script from temp, R015 credential-file access, R016 process-injection signature, R017 persistence-location write, R018 inhibit system recovery.
- **Behavioural bursts (`detection/aggregator.py`)**: B001 to B005 (file enumeration, execution, connection, scanning, mass deletion).
- **Ransomware (C15)**: an endpoint-event detector for mass extension changes (`C15_EVT_RANSOMWARE`), plus EMA, entropy and rename-storm signals, served by a dedicated lane.
- **Other detectors**: C10 identity and impossible travel, C14 DNS / DoH / JA4 / LOLBin, C19 kernel integrity (LKRG), C20 bulk and sensitive-file exfiltration, C9 memory and exploit baselines.
- **Models**: a 17-feature behavioural vector with EWMA baselines and an Isolation Forest (sklearn live; signed ONNX models run in shadow). The spiking network is evaluated in shadow only.
- **Deception**: canary files and HTTP canary, a low-interaction SSH honeypot on an isolated network, rotating decoys.

## Build and run (lab)

Prerequisites: Linux with a recent kernel and BTF, root for the agent, Docker with Compose, Rust (stable), Node 18+, Python 3.

```bash
# agent (debug build) and gateway
(cd agent/rust && cargo build --locked)
(cd gateway && cargo build --locked)

# operator console
(cd dashboard/command && npm ci && npm test && npm run build)

# base stack and overlays: ALWAYS validate the file list before bringing anything up
docker compose -f docker-compose.yml -f docker-compose.blueprint.yml -f <more overlays> config -q
docker compose -f docker-compose.yml -f docker-compose.blueprint.yml -f <more overlays> up -d --no-deps <service>

# run the agent on the host (needs root)
sudo agent/rust/target/debug/ghost-agent
```

Notes on the compose stack:
- `docker-compose.yml` holds the original services (canary, detection, dashboard-api, prometheus, grafana). The `sidestores` service is in `docker-compose.sidestores.yml`. `docker-compose.blueprint.yml` adds the replicated-log path (redpanda, gateway, storage-lane, ransomware-lane, detection). Other overlays add the control plane, GCRF, federated learning, the honeypot, ClickHouse, PostgreSQL, the object store, authentication and TLS for the broker, and observability.
- Print rendered configuration only with `config -q`; the full output can contain secrets.
- When recreating `control`, `detection` or `gcrf`, include `docker-compose.observability.yml`. When recreating `dashboard-api` or `sidestores`, include the base file plus the control and GCRF overlays. If `config -q` fails with "neither an image nor a build context", an overlay mentions a service whose file is missing from the list: build the list from all running containers' `com.docker.compose.project.config_files` labels.
- `start.sh` is the original one-command start for the base stack only. It predates the overlays.
- A static musl agent build is in `agent/rust/build-musl.sh`.

## Kernel note (eBPF agent)

On Ubuntu kernels 7.0.0-38 and later (tested on 7.0.0-44), tracepoints for syscalls that take user pointers (execve, openat, rename and others) only run on the CPU the probe attached on, unless a perf event exists on every CPU (Launchpad LP#2170225). The agent opens plain counting events on all other CPUs at start-up to avoid this. Verify with `scripts/check_syscall_tp_cpus.sh`. A CPU that comes back online after start-up gets fresh counters within 2 s (the agent checks /sys/devices/system/cpu/online).

## Testing

- Python unit tests sit beside the code (`detection`, `lanes`, `control`, `db`, `dashboard/api`, `trust`, `fl`, `gcrf`, `compliance`, `deception`) and run with `python -m unittest` (they use `unittest`, not pytest). A few `detection/test_*.py` files are scripts: run them directly (`python detection/test_alert_path.py`).
- `tests/` holds integration, regression, chaos, false-positive and performance suites that need a running stack.
- `dashboard/command` uses Vitest (`npm test`).
- **Never run the Ghost Core test suite against a live database.**
- Lab detection validation (ransomware by process id, connect rules, C20, scan, load test): `scripts/validation/`.
- CI: `.github/workflows/ci.yml` runs the Python unit tests (`scripts/ci_python_tests.sh`) and `cargo test --locked` on every push and pull request; `.github/workflows/model_pipeline.yml` trains, signs and deploys models on `model-v*` tags and weekly; `release.yml` builds the static agent on `v*` tags, signs it with cosign and generates SLSA level 3 provenance.

## Security model

- Mutual TLS between agent, gateway, control plane and federation; certificate pinning on the legacy agent link.
- Signed commands (exact signed bytes verified first, then parsed), a root-signed trust policy, hybrid Ed25519 + ML-DSA-65 signatures for models and releases, a sealed key store with a KMS/HSM client (software token tested; no hardware HSM).
- Private keys, certificates and credentials do not belong in git. `scripts/pki.sh` generates a PKI into a directory outside the repository, and `scripts/unseal_command_keys.sh` loads command-signing keys into RAM-only storage after you type their passphrases.
- Customers can verify an agent binary independently: see `docs/customer-verification.md`.

## Honest status

| Area | State |
|---|---|
| Detection (ransomware, connect rules, C20, scan) | Validated on labelled workloads, one run each, on one VM |
| Load behaviour | One run on the current stack passed 8/8 (11 Dec: about 10.8k events/s for 80 s, every consumer drained 147 s after the load ended, same agent process, no container restarts). Earlier runs missed the 300 s recovery criterion until an idle alert-forwarder consumer group was found and fixed. Single VM, one run |
| Windows agent | Compiles and type-checks; never run end to end on Windows |
| Federated learning | Built and tested with simulations and real telemetry slices; no live round with many participants |
| GraphSAGE | Code present; not trained on real labelled data |
| Regional cells, Firecracker isolation, hardware HSM | Not possible on the single lab machine |
| Backups | Local; no off-host copy configured yet |
| Legacy pipeline | Retired 11 Dec 2026 (stopped, container and compose service removed); the DuckDB side stores run in `sidestores`. `causal-engine/ensemble.py` still polls the old pipeline API and is not running |

`docs/TECHNICAL_DEBT.md` lists known gaps and why each was deferred. `docs/DISASTER_RECOVERY.md` records measured recovery numbers (dated; parts predate the current stack).

## License

Proprietary. All rights reserved, Ghost Layer Technologies.
