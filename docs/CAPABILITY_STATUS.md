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
| Compliance: breach notifier, residency enforcer | Built, not wired | `register_breach` has no production caller; residency enforcer logs but does not block (CMP-02..04) |
| SIEM export | Tested | high-water mark advances only after delivery; `--protocol tls` verifies the SIEM certificate (udp/tcp stay plain); service overlay `docker-compose.siem.yml`, not yet run against a live SIEM |
| Email phishing detector, threat feed, other unwired modules | Built, not wired | listed in the audit register for a finish-or-remove decision |
| RL / autonomous destructive response | Not built, by decision | |
