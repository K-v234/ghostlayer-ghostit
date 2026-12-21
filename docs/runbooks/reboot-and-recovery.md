# After a reboot or power-off

What comes back by itself: all containers except GCRF, the `ghostit-agent` service, the daily timers (`ghostit-cert-renew`, `ghostit-container-state`, `ghostit-isolation-allow`).

What does not: **GCRF**. Its command keys live on tmpfs (`/run/user/1000/ghostit/`) and are gone after every reboot, so GCRF stays down until a human unseals them with the HSM PIN. Expect the alert "Container is not running" for `ghostit-gcrf` about 3 minutes after Prometheus comes up. That is correct behaviour.

## Steps
1. Check the basics: `docker ps | wc -l` should be 22 before GCRF and 23 after (plus the header line). `systemctl is-active ghostit-agent` should say active.
2. Unseal and start GCRF. Run it directly in the terminal, with NO pipe (`| cut`, `| tee`), because a pipe holds back the PIN prompt:

        bash ~/tr/gcrf_up.sh

   (the helper calls `scripts/unseal_command_keys.sh`, asks the HSM PIN, then `docker start ghostit-gcrf`).
3. Verify: `docker inspect -f '{{.State.Status}}/{{.State.Health.Status}}' ghostit-gcrf` shows `running/healthy`; `docker exec ghostit-gcrf printenv GCRF_ACTIONS_ENABLED` shows `false`; two files in `/run/user/1000/ghostit/`.
4. Verify the pipeline: events in ClickHouse in the last 5 minutes (see service-state.md, "No events stored").
5. Alerts clear on their own within a few minutes; a resolved message arrives at the webhook.

## Notes
- Prometheus has no data for the time the machine was off. That gap is expected, not an incident.
- Scripts that recreate containers via compose export `GCRF_COMMAND_KEY_FILE` and `GCRF_COMMAND_MLDSA_HOST_FILE` pointing at the unsealed files; unseal first.
