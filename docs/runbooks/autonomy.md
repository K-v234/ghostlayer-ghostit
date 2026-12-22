# Bounded autonomy for isolation (off by default)

GCRF may approve its OWN isolation proposal, only inside a signed envelope (`gcrf/autonomy.py`). Nothing changes until all of this is done on purpose.

## What the envelope allows
Two approvers sign a policy file. Each entry names ONE tenant and ONE endpoint (no wildcards), action `isolate_network` only, an owner, a reason,
a lifetime of at most 30 days, `min_severity` (high or critical), `min_confidence` (0.5 to 1), `max_per_hour` (1 to 5).
GCRF approves only incident proposals that meet those minimums, whose history advice is not `noisy`, and while the hourly limit is not used up.
Approval is made as user `gcrf-autonomy` through the normal desk, so the audit trail, the tenant command policy, expiry, fencing token and the isolation's own deadline all still apply.
Simulation (`GCRF_ACTIONS_ENABLED` not true) still only records what would have happened.

## Kill switch (either one stops it within one cycle)
    sudo touch /run/gcrf/autonomy.off        # file kill switch (path GCRF_AUTONOMY_KILL)
    set GCRF_AUTONOMY=off and recreate gcrf  # or delete the policy file: autonomy ends at once

## Turn it on (lab first, one lab endpoint only)
1. Each approver makes a key: `python -m detection.suppression keygen ~/aut_alice.key alice autonomy_trust.json` (one TRUST file for autonomy only; share only the trust file).
2. Write `autonomy_policy.json` with one entry, then each approver runs `python -m gcrf.autonomy sign autonomy_policy.json ~/aut_alice.key alice`; check with `python -m gcrf.autonomy verify autonomy_policy.json autonomy_trust.json`.
3. Mount both files into gcrf and set `GCRF_AUTONOMY=on`, `GCRF_AUTONOMY_FILE`, `GCRF_AUTONOMY_TRUST`, `GCRF_AUTONOMY_STATE` (a writable path that remembers the highest serial). Recreate only gcrf with the compose file list from its labels.
4. Test in SIMULATION first: a lab incident should produce an approval by `gcrf-autonomy` and a `simulated` result. Only after that, in a controlled window, enable real actions for that one endpoint.
