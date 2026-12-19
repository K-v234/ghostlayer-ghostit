# Containers

State comes from `scripts/container_state_metrics.sh` (every minute, systemd timer `ghostit-container-state.timer`). The watched list is `/etc/ghostit/expected-containers.list`; edit it when containers are added or retired.

## Container is not running (`ghostit-container-down`)
The label `name` says which. Detection takes about 3 minutes. A paused container (`docker pause`) also counts as not running: `docker unpause <name>`.
1. `docker ps -a --filter name=<name>` and `docker inspect -f '{{.State.Status}} exit={{.State.ExitCode}} finished={{.State.FinishedAt}}' <name>`
2. `docker logs --tail 50 <name>`
3. GCRF after a reboot: see reboot-and-recovery.md.
4. Otherwise `docker start <name>`; if the container was started through compose with extra files, recreate it with the same compose file list (see the labels `com.docker.compose.project.config_files`) and never use `--remove-orphans`.
5. If it stops again, do not loop: read the logs and fix the cause first.

## Container is unhealthy (`ghostit-container-unhealthy`)
Docker's own health check is failing. `docker inspect -f '{{json .State.Health}}' <name>` shows the last probe outputs. Read `docker logs --tail 80 <name>`. A restart (`docker restart <name>`) is acceptable once the logs are saved. Only containers that define a health check can raise this alert; 9 containers have none (grafana, prometheus, exporter and the honeypot have one; the rest are covered by scrapes, consumer groups and the container state job).

## Container keeps restarting (`ghostit-container-restarting`)
Docker restarted it automatically within the last 15 minutes, which means it crashed. `docker logs --tail 100 <name>` and look for the first error, not the last. Fix the cause before restarting again.

## Container state check has stopped (`ghostit-container-check-stale`)
Container alerts are blind until the job runs. `systemctl status ghostit-container-state.timer ghostit-container-state.service`; `docker info` must work; `ls -l /etc/ghostit/metrics/containers.prom` (age under 2 minutes). Run once by hand: `sudo systemctl start ghostit-container-state.service`.
