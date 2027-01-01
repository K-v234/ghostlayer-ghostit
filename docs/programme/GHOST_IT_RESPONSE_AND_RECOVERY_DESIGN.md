# Ghost IT response and recovery design (PROPOSED, design only)

Status: DRAFT. Current facts: GCRF is the only action authority (`gcrf/`). Real actions are off unless `GCRF_ACTIONS_ENABLED` is true (default false, `gcrf/engine.py`). Bounded autonomy exists only inside a signed two-approver envelope and is off unless `GCRF_AUTONOMY` is exactly `on` (`docs/runbooks/autonomy.md`, `gcrf/autonomy.py`, TESTED). `causal-engine/autonomous_response.py` is legacy and must not be reactivated.

## Staged autonomy (proposed levels)
R0 observe only. R1 recommend to a human. R2 human-approved action through GCRF. R3 bounded action in a signed envelope (isolate_network only, one tenant and endpoint, at most 30 days, rate-limited). R4 broader actions: not designed, not to be built. Current approved ceiling in the lab: R2, with R3 exercised in simulation only. Autonomy stays disabled until the owner names two approvers.

## Controls that must hold
Audit trail through the normal desk; tenant command policy; expiry; fencing token; action deadline; kill switch (file `/run/gcrf/autonomy.off`, or env off, or deleting the policy). No wildcard targets. No destructive action on real endpoints or persistent volumes.

## Recovery verification (PROPOSED, not built)
An action is complete only when its effect is verified from independent telemetry: isolation confirmed by absence of new flows from the endpoint and by a sensor-health heartbeat; rollback confirmed by restored connectivity. An unverifiable action is reported UNKNOWN, not success. Verified recovery is required before governed learning uses any outcome as a label.

## Backup and disaster recovery
Existing: `docs/DISASTER_RECOVERY.md`, `docs/runbooks/backup-and-rebuild.md`. Blockers: off-host backup target (B3). Backup keys never leave the VM with backups. No restore test on live data.

## Failure modes
Action on a false positive; isolating the sensor's own path; unseal needed after VM reboot (operator types the PIN); restarting GCRF loses the key unlock. Each needs a runbook line before any R3 use beyond simulation.

## Status
GCRF and envelope BUILT and TESTED. Recovery verification PROPOSED. No real-action result is claimed.
