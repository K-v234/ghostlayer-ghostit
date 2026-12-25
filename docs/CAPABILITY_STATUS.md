# Capability status (DOC-05)

One honest label per capability, so nobody reads a module's existence as a working feature.
Labels: **Live** (run on the lab VM or PC and seen working), **Tested** (unit/integration tests pass, not yet proven live),
**Simulation** (decides and logs, does not act), **Built, not wired** (code exists, nothing calls it in production),
**Not built**. Last checked 24 Dec 2026 against the code on the audit branches; update this file in the same change that changes a label.

| Capability | Label | Notes |
|---|---|---|
| Linux agent: eBPF capture, signed releases, enrolment | Live | VM `vm-test` |
| Linux agent: critical-event lane with waiting instead of dropping | Tested | live load test still to do |
| Windows agent: collection, enrolment, check-in | Live (lab PC) | ETW capture; WIN-04 (C++ build) needs a Windows toolchain |
| Windows control agent: ping, report_status, isolate_network, release_isolation | Tested (Linux and Windows CI) | probe_collector and restart_collector are Linux only |
| Gateway: mTLS ingest, replay window | Live; window survives restart only with `docker-compose.gateway-replay.yml` | REL-04 |
| Detection rules and behavioural AI | Live | alerted windows are not learned from (AI-04) |
| Alert pipeline durability (spool, dead letter, offsets) | Tested | REL-05..09 |
| Dashboard and operator verdict screen | Live | |
| GCRF recovery decisions | Simulation | `GCRF_ACTIONS_ENABLED` off; executing actions needs the command channel (GCRF-01) |
| Graduated autonomy | Simulation, off | needs a signed policy and weeks of human verdicts first |
| Threat mesh (cross-deployment confirmation) | Tested | counts distinct named deployments only |
| Post-quantum hybrid transport on the gateway | Live (lab) | pre-standard Kyber768 via liboqs, no transcript binding, prototype interceptor (PQ-04..06): not a compliance claim |
| Federated learning | Tested | privacy budget cap in fl/ is a lab value (FL-03) |
| Compliance: breach notifier | Wired, OFF by default (needs legal review before it is switched on) | A named person's true-positive verdict on a high or critical incident records a pending breach (`GHOST_BREACH_REGISTER=1`); a timer emails the pending ones to the tenant's DPO (`GHOST_BREACH_SEND=1`). Not run live yet. Whether personal data was affected is a legal call the platform does not make (CMP-04, `docs/runbooks/breach-notification.md`) |
| Compliance: residency enforcer | Built, not wired | logs but does not block (CMP-02..03) |
| SIEM export | Tested | high-water mark advances only after delivery; `--protocol tls` verifies the SIEM certificate (udp/tcp stay plain); service overlay `docker-compose.siem.yml`, not yet run against a live SIEM |
| SSH brute-force (T1110) source | Tested (unit), not yet live | the Linux agent tails the auth log (`agent/rust/src/auth_tail.rs`, `GHOST_AUTH_LOG`, off with `GHOST_AUTH_TAIL=0`) and sends `auth_failure` events through the normal outbox and gateway. Needs a log file: a system that only logs to journald has none, and the agent says so |
| Agent telemetry-loss report (AG-01) | Tested (unit) and live on the lab VM (25 Dec 2026) | the Linux agent counts kernel ring overflows, standard-channel drops and critical-channel waits; every 30 s (`GHOST_LOSS_REPORT_SECS`, 5 to 3600; off with `GHOST_LOSS_REPORT=0`) it sends ONE `telemetry_loss` event on the durable lane if any counter moved, with the new losses and the totals as attributes (`agent/rust/src/lossreport.rs`). Silent while nothing is lost. Live result: `scripts/ops/load_test_critical_lane.sh` with 16 workers made the standard ring overflow; one report was stored (`args`: ring_standard=118574 new in 30 s, critical ring 0) and all 300 critical execs still arrived. A light run (2 workers) loses nothing and sends nothing. Read it with `select received_dt, args from ghost_events where type='telemetry_loss'`. The numbers are in `args` because the table has no attribute columns. The Windows collector does not send this yet; its ETW loss counters are in `collector.log` only |
| Stable event identity (WI-ID-01) | Tested (unit), not yet live | Linux ids are `ebpf.<boot>.<seq>`; the Windows collector names each event once (`src`) and the sidecar uses that as the id, so a replayed line keeps its first copy's id. The raw archive writer and the detection/lane reader drop repeats on tenant/endpoint/event_id (WI-DL-01, unit-tested, not live; window `GHOST_ARCHIVE_SEEN_CAP`, default 200,000 events); alerts, incidents and the graph do not dedupe yet. `docs/production_readiness/EVENT_CONTRACT.md` |
| Windows telemetry-loss report (WI-DL-03) | Tested (unit, cross-build), not yet live | the collector's ETW watchdog reads the session's `EventsLost` and `RealTimeBuffersLost` and its own queue-drop count every 5 s and, when one moved, sends ONE critical `telemetry_loss` event per 30 s (`windows-agent/src/loss_report.h`; `comm=ghost-collector`; numbers also in the stored `args` text). A restarted ETW session counts as new loss, never as negative. Read it with `select received_dt, args from ghostit.ghost_events where machine_id='<endpoint>' and type='telemetry_loss'`. Quiet means nothing was lost since the last report. Needs the new `GhostITAgent.exe` AND a sidecar that keeps critical events on the durable lane (the current one does). Not proven: an induced ETW overrun on the lab PC; the zero counters seen so far say nothing about the report path |
| JA4 known-C2 hash list | Tested, needs the overlay | `docker-compose.ja4.yml` mounts `data/ja4_hashes`; check the detection log line shows the hash count |
| Honeypot network egress filter | Tested with stubs, not yet live | `scripts/ops/install_deception_egress.sh install` (boot plus every minute); `deception/egress.sh verify` |
| Archive replication to the object store | Tested (unit), timer not yet live | `scripts/systemd/ghostit-archive-replicate.timer`; see `docs/runbooks/archive-replication.md` |
| Agent self-watch (separate process) | Tested (install snippet), not yet live | `agent-releases/install.sh` installs `ghostit-agent-watch.service`; alerts via Telegram if configured, else critical journal lines |
| Firecracker/KVM honeypots, moving-target defence, WireGuard announce, DoH detection, GraphSAGE demo | Built, not wired | DEC-01..05, DET-04, AI-01..03: parked, not claimed |
| RL / autonomous destructive response | Not built, by decision | |
