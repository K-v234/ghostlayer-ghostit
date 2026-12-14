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
