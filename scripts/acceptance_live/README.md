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
