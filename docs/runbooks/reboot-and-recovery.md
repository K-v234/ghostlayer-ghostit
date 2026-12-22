# After a reboot or power-off

What comes back by itself: all containers except GCRF, the `ghostit-agent` service, the daily timers (`ghostit-cert-renew`, `ghostit-container-state`, `ghostit-isolation-allow`).

What needs a human: **GCRF's command keys**. They live on tmpfs (`/run/user/1000/ghostit/`) and are gone after every reboot. GCRF itself starts by itself (the key FOLDER is mounted, not the two files), but without keys it only observes and diagnoses; it cannot send any command until a human unseals them with the HSM PIN: `bash scripts/gcrf_unlock.sh` (it also restarts GCRF and shows it is healthy, in simulation, with the keys visible). Containers created before this change still mount the two files and stay down after a reboot until recreated once with the new compose file (see the steps in docs/runbooks/service-state.md, "Recreate GCRF").

## Steps
1. Check the basics: `docker ps | wc -l` should be 22 before GCRF and 23 after (plus the header line). `systemctl is-active ghostit-agent` should say active.
2. Unseal the keys and restart GCRF. Run it directly in the terminal, with NO pipe (`| cut`, `| tee`), because a pipe holds back the PIN prompt:

        bash ~/ghostlayer-ghostit/scripts/gcrf_unlock.sh

   (it calls `scripts/unseal_command_keys.sh`, asks the HSM PIN, then `docker restart ghostit-gcrf`; the older `~/tr/gcrf_up.sh` only works while the container uses the old file mounts).
3. Verify: `docker inspect -f '{{.State.Status}}/{{.State.Health.Status}}' ghostit-gcrf` shows `running/healthy`; `docker exec ghostit-gcrf printenv GCRF_ACTIONS_ENABLED` shows `false`; two files in `/run/user/1000/ghostit/`.
4. Verify the pipeline: events in ClickHouse in the last 5 minutes (see service-state.md, "No events stored").
5. Alerts clear on their own within a few minutes; a resolved message arrives at the webhook.

## Notes
- Prometheus has no data for the time the machine was off. That gap is expected, not an incident.
- Scripts that recreate containers via compose export `GCRF_COMMAND_KEY_FILE` and `GCRF_COMMAND_MLDSA_HOST_FILE` pointing at the unsealed files; unseal first.
