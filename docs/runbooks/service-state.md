# Service state and security alerts

Read ClickHouse safely: use the repo `.env` for the password without printing it, always bound `ghost_events` queries by `received_dt`:

    docker exec -e CLICKHOUSE_PASSWORD="$GHOST_CH_PASSWORD" ghostlayer-ghostit-clickhouse-1 clickhouse-client -u ghostit -d ghostit --max_memory_usage=1000000000 -q "select count() from ghost_events where received_dt > now() - INTERVAL 10 MINUTE" </dev/null

## No events stored for 10 minutes (`ghostit-telemetry-silent`)
Walk the path from the front: (1) `systemctl is-active ghostit-agent` and `journalctl -u ghostit-agent -n 50 --no-pager`; (2) `docker logs --tail 50 ghostit-gateway`; (3) Redpanda (pipeline-health.md); (4) writers and ClickHouse (storage-and-disk.md); (5) certificates (certificates.md), since an expired or revoked certificate stops the agent. After the VM was off or rebooted, the first events can take a minute.

## Endpoint has not checked in for 5 minutes (`ghostit-endpoint-silent`)
One machine stopped reporting. On the machine: agent service status and logs. Server side: is its certificate valid and not listed in `/etc/ghostit/revoked/revoked.txt`; is the gateway reachable from it. If the endpoint was isolated by GCRF on purpose, silence is expected.

## Signed command open for over 10 minutes (`ghostit-command-stuck`)
A signed command was created but not completed. Check `docker logs --tail 50 ghostit-control` and `ghostit-gcrf`, that the agent is active, and the command status in the dashboard. GCRF stays in simulation: nothing executes on the machine unless actions are enabled, so a simulated command can look open; confirm the mode before treating it as a fault.

## Approval waiting over an hour (`ghostit-approval-waiting`)
A two-person approval is pending. Someone with the approver or tenant_admin role must decide it in the dashboard (the requester cannot approve their own). Approvals expire; an expired one must be requested again.

## Canary decoy touched (`ghostit-canary-hit`)
A security event, not a fault. Something touched a decoy. Do not restart anything. Open the alert in the dashboard, note which decoy and which machine, check the incident and the isolation desk, and decide whether to isolate the machine (needs the normal approval). Preserve logs: `docker logs ghostit-canary > ~/canary-$(date +%F-%H%M).log`.

## GCRF recovery failed or escalated (`ghostit-gcrf-unhealthy`)
A recovery ended failed, escalated, rolled back or isolated. Open the recovery in the dashboard, read `docker logs --tail 100 ghostit-gcrf`, and confirm GCRF is running in simulation (`docker exec ghostit-gcrf printenv GCRF_ACTIONS_ENABLED` must print false). GCRF down after a reboot is a different case: reboot-and-recovery.md.

## Exporter query failing (`ghostit-exporter-query-failing`)
One of the exporter's database queries fails; the metric `ghostit_exporter_query_ok{query="..."}` says which. Check the exporter logs (`docker logs --tail 30 ghostit-exporter`), that the read-only accounts still exist, and that Postgres and ClickHouse are healthy. Other alerts based on that metric are blind until it is fixed.

## Hardening switches (set by the operator, nothing changes until the container is recreated)
- Control port: set `GHOST_CTL_BIND=<address endpoints connect to>` in `.env` (example `192.168.154.130`), then recreate ONLY the `control` service with the exact compose file list recorded on the running container's labels (never from an empty list). Then check `ss -ltn | grep 9444` shows that address and that `win-test-01` still checks in. Unset now FAILS the deploy (it used to publish on all addresses); loopback 127.0.0.1:9444 is always published as well. Put `GHOST_CTL_BIND=` and `GHOST_GW_LAN_BIND=` in `/etc/ghostit/bind.env` (addresses only, no secrets) and have your redeploy script source it.
- Ignored-cgroup watcher: `sudo bash scripts/ops/install_cgroup_watch.sh` replaces the unit `ghostit-cgroups.service` so it runs a root-owned copy under `/opt/ghostit/scripts` instead of the script in the git checkout (the old unit is kept as `.bak`), and restarts it.

## Recreate GCRF (once, to get auto-start after reboot)
The container must be recreated because its mounts change (key folder instead of two key files). Read the compose file list from the running container first, never type it from memory: `docker inspect -f '{{index .Config.Labels "com.docker.compose.project.config_files"}}' ghostit-gcrf`. Then, from the repository root with `.env` loaded: `docker compose -p <project> <the same -f list> up -d --no-deps --force-recreate gcrf` (no `--remove-orphans`). Keep `GCRF_ACTIONS_ENABLED` unset or `false`. Afterwards `bash scripts/gcrf_unlock.sh` once. To test: reboot, `docker ps` shows `ghostit-gcrf` running, its log says "GCRF holds no command key", and `scripts/gcrf_unlock.sh` loads them.
