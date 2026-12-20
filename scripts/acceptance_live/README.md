# Live acceptance run (Ghost LIFE roadmap section 3)

Run on the VM only, one at a time, in this order. They are the scripts that produced the 14 Dec 2026 results
(part A 25 of 25, part B 7 of 7); the reports are written to ~/tr/acceptance_live.json and ~/tr/acceptance_live_partB.json.

- `part_a_isolation.sh`: a decoy file is read in the canary container; deception alert and a new critical incident; proposal;
  requester refused; named human approves; the real debug agent applies the real nftables rule on this VM's host firewall for about
  a minute (loopback and the management containers stay open); external probe from a container; witnesses; release; verdict;
  explanation with record ids. It stops GCRF and the ghostit-agent service for the run and starts them again, closes open vm-test
  incidents, and restarts detection so the correlator starts a new incident. Needs `sudo`.
- `part_b_history.sh`: a second decoy read after a detection restart; the running GCRF (simulation) proposes; the proposal carries
  the history of the earlier verified case (advice proven) as an annotation; nothing is isolated; the explanation names the earlier case.
- `p4d_live.py`: helper used by part A (cycle, records, close); copy it to `~/tr/p4d_live.py`.

Dependencies on this VM that are not in the repository: `~/agent_cmd_e2e.sh` (REPO, PKI, BPF, C, RUN, K), `~/start_agent2.sh`,
the unsealed command keys under /run/user/UID/ghostit (run `bash ~/tr/gcrf_up.sh` after a reboot), the built debug agent,
`ghostlayer-ghostit-gcrf:latest` and `ghostlayer-ghostit-detection:latest` images.

Honest limits: the probe is a container on the docker bridge, not a machine off the host; steps for the model pipeline and a
Windows endpoint are not part of these runs; the isolation uses this VM's own firewall, not a separate namespace.

- `part_a_production_agent.sh`: the same run as part A, but against the installed `ghostit-agent` service instead of a debug agent
  (the service is never stopped or killed; detection is not restarted). Run `bash ~/tr/p95.sh` first so the service has the current
  management addresses in `GHOST_ISOLATION_ALLOW`; the script aborts if they differ. If a real alert on the live agent makes the desk
  propose for another incident first, that proposal is denied (actor `acceptance-run`) and the desk cycles again until the canary
  incident has its proposal. Result of the 14 Dec 2026 run: 25 of 25 (report `~/tr/acceptance_live_prod_agent.json`). Its first run failed
  14 of 25 because the installed agent binary predated the isolation code; rebuild it with `cargo build --release --locked` in
  `agent/rust` and install it before running.

- `part_c_screen_decision.sh`: the operator makes the decisions on the dashboard's Response screen. A decoy read gives a new incident
  and a proposal; the script then waits (5 minutes) while a named person logs in at `http://localhost:8001/command/` and presses
  Approve isolation; the desk executes on the installed agent; release is by command line; the script waits again (3 minutes) for the
  verdict to be clicked on the same screen. Open the screen and log in before starting. Needs `~/tr/p100_prod.sh` (the production-agent
  variant of part A) for its helper functions, and the same VM-only files as part A. Result of the 14 Dec 2026 run: 16 of 16
  (report `~/tr/acceptance_live_ui_decision.json`). The first attempt timed out because nobody opened the screen.

## Part D: second tenant on a real agent (roadmap step 17)

    bash scripts/acceptance_live/part_d_second_tenant.sh

Issues a 7-day certificate for tenant customer-test-002 (endpoint vm-test-b), runs a second REAL ghost-agent in its own network namespace attached to the ghostit bridge (own hostname, own isolation rules, same eBPF object), enrols it, then runs the whole flow for that tenant: pending proposal, self-approval refused, named human approves, signed isolate command, isolation confirmed by the agent, external probe blocked, three witnesses, release, connectivity restored. While tenant B is isolated it checks that tenant A (the production agent) is untouched: endpoint active and still reporting, host has no isolation table, still reachable, its executed-command log unchanged, no new approved or executed proposals.

Limits: the tenant B incident is a labelled test row (not a canary hit); the second agent's eBPF probes see the whole host, so host events are also stored under tenant customer-test-002 while it runs; the script stops ghostit-gcrf for the run and restarts it; it needs the VM-only helpers ~/agent_cmd_e2e.sh and ~/tr/p4d_live.py; the tenant B certificate stays on disk (7 days). First run had two checks that read a root-only log through a user redirect (so one pass was empty evidence and one failed); fixed, rerun 28 of 28.


## Part E: collector failure healed by GCRF (step 18)

`part_e_collector_heal.sh` runs the debug agent (with the fault injector) as tenant customer-test-002 in its own
network namespace, detaches its collector 60 s after start, and lets GCRF (recreated with actions on, one resource,
silence 45 s) detect, diagnose, restart the collector and verify. It then checks that telemetry flows again and that
tenant A (the production agent) received no command. On exit GCRF is recreated with its original configuration
(simulation). Last run: 13 of 13 pass. The post-repair event count is the outbox backlog draining, not a steady rate.

## Part F: per-role login matrix

`part_f_role_matrix.sh` logs in as one throwaway user per role (platform operator, tenant admin, responder, analyst,
approver, viewer) plus a tenant admin of an empty tenant, and checks about 40 route and role combinations: the right
allow or deny for each role (including that platform operators have no tenant data and approvers have no endpoint list),
that the empty tenant sees nothing of customer-test-001, that `active_sessions` is shown to operators only, that bad input
to `/api/causal/analyze` is a 400, that no login or a made-up token is a 401, that five wrong passwords lock the user, and
that logout kills the session. The temporary users and tenant are deleted on exit. Success line: `MATRIX: N checks, 0 failed`.

## Part G: adversarial tests against the live gateway
`part_g_gateway_attacks.sh` attacks the real ingest gateway with a throwaway attacker identity (customer-test-003 / zz-attacker) and a rogue CA: no certificate, rogue-CA certificate, identity fields that contradict the certificate, bad input, replay, and a revoked certificate (temporary deny-list line, restored afterwards). It also checks that accepted events are stored under the certificate's tenant only. Not covered: the control channel with a foreign certificate, the honeypot account's right to write alerts for any tenant, expired certificates (unit tests only).

## Part H: command channel attacks (part_h_control_attacks.sh, ctl_attack.py)

Live attack test against the control service on port 9444. It issues a one-day certificate for the test identity customer-test-003/zz-attacker,
builds a rogue CA and an expired certificate, and checks: no certificate, rogue-CA certificate and expired certificate are refused (the expired one
also at the gateway); a request that claims another tenant and endpoint is still served as the identity in the certificate; the attacker receives no
commands of another endpoint; reporting a result for another endpoint's command, an unknown id, a malformed id or no outcome is refused and the
other endpoint's command record is unchanged; a 70 KB message is refused; the trust file holds no private key; and after `control.cli revoke` the
attacker is refused with PERMISSION_DENIED. All certificates and keys it creates are deleted. The attacker endpoint row stays, status revoked.
The gateway deny list is never touched. Not covered: a stolen but valid certificate of a real endpoint (that is what revocation is for).

    bash scripts/acceptance_live/part_h_control_attacks.sh

## Part I: disk full (archive writer)

Run: bash scripts/acceptance_live/part_i_disk_full.sh (no sudo, touches nothing live).
A throwaway container gets a 1 MB tmpfs, the test fills it until writes fail with ENOSPC and runs the real ArchiveWriter against it.
Checks: the write raises; no offset is committed; nothing is shipped; after space is freed the held alerts are written once and read back.
Not covered: Redpanda, ClickHouse, PostgreSQL and the object store on a full disk (they share one filesystem; the 20 percent and 10 percent disk alerts are the protection).
