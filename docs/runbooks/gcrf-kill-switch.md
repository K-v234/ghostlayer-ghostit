# GCRF kill switches: stop real actions at once

Forces GCRF into observation only: it still observes, diagnoses and records what it would have done; it sends nothing to any endpoint.
It is checked at the start of a repair and again right before the action, so a switch thrown mid-repair stops the action.

## Turn on (on the platform host)
    sudo mkdir -p /etc/ghostit/gcrf-kill
    sudo touch /etc/ghostit/gcrf-kill/all                      # everything
    sudo touch /etc/ghostit/gcrf-kill/tenant.<tenant_id>        # one tenant
    sudo touch /etc/ghostit/gcrf-kill/resource.endpoint_<tenant>_<endpoint>   # one resource ('endpoint:T/E' with : and / written as _)

## Turn off
    sudo rm /etc/ghostit/gcrf-kill/all      # (or the file you created)

## Check it took effect
    docker logs --since 5m ghostit-gcrf 2>&1 | grep "observation only"

## Rules built in
- A directory that exists but cannot be read, or a path that is not a directory, counts as ON (refuse).
- A missing directory is normal (nothing killed). The compose file mounts `/etc/ghostit/gcrf-kill` read-only into the container; the first deploy creates it empty.
- An approved isolation that meets a switch is recorded as `simulated` and the approval is spent: approve again after the switch is off.
- This is separate from the autonomy kill switch (`docs/runbooks/autonomy.md`) and from `GCRF_ACTIONS_ENABLED` (off = simulation for everything).
- Not covered here: a missing or unverifiable signing key already stops a capsule from being selected (it verifies against the trust file); the endpoint control agent has its own floor.
