# Live drills (Blueprint section 15)

Run on the VM only, one at a time. Never chain drills back to back: GCRF's hourly budget and its cooldowns carry over from one drill to the next, and a drill that fails can leave the endpoint isolated.

- `sudo -v` first (the drills start the agent with sudo).
- `GHOST_API_KEY` comes from the environment or `./.env`. It is not stored in these files.
- Several drills read `REPO`, `PKI` and `BPF` from `~/agent_cmd_e2e.sh`. Copy `scripts/drills/agent_cmd_e2e.sh` there and adjust the paths for your machine.
- `gcrf_drill4.sh` (healing budget) needs a clean hour: no recovery in the last 60 minutes and no canary hit in the last 30 minutes, and every endpoint `active` (not isolated). `run_drill4_clean.sh` checks that before it starts.
- `agent_cmd_e2e.sh` itself is stale: it signs as `ghost-command-key-1`, which expired on 2026-11-26. The drills only read `REPO`, `PKI` and `BPF` from it.
