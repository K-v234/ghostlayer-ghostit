# Ghost IT runbooks

Every alert in Grafana (folder "Ghost IT Alerts") has an entry below. Alerts are delivered to the dashboard webhook (`/api/alerts/grafana`), so they also appear in the dashboard alert log.

Standing rules for every runbook:
- GCRF actions stay disabled (`GCRF_ACTIONS_ENABLED=false`, simulation) except inside test scripts.
- Never print or paste passwords, PINs, API keys or private keys. Never run `test_ghostcore.py` or any DB test against the live database.
- Read first (`docker ps -a`, `docker logs --tail 50 <name>`), change second. Restart one container at a time and re-check.
- After a reboot, start with `reboot-and-recovery.md`.

| Alert uid | Alert | Severity | Runbook |
|---|---|---|---|
| ghostit-cert-expiry-7d | Certificate expires within 7 days | critical | certificates.md |
| ghostit-cert-expiry-21d-manual | Certificate that is not renewed automatically expires within 21 days | warning | certificates.md |
| ghostit-cert-check-stale | Certificate check has not run for 36 hours | warning | certificates.md |
| ghostit-cert-renewal-failed | Certificate renewal failed | critical | certificates.md |
| ghostit-container-down | Container is not running | critical | containers.md |
| ghostit-container-unhealthy | Container is unhealthy | critical | containers.md |
| ghostit-container-restarting | Container keeps restarting | warning | containers.md |
| ghostit-container-check-stale | Container state check has stopped | warning | containers.md |
| ghostit-detection-shed | Detection shed events from the topic | warning | pipeline-health.md |
| ghostit-detection-down | Detection metrics target is down | critical | pipeline-health.md |
| ghostit-lag-alerts | Alert topic consumer is behind | critical | pipeline-health.md |
| ghostit-lag-events | Event topic consumer far behind | warning | pipeline-health.md |
| ghostit-consumer-stuck | Consumer group stopped consuming | critical | pipeline-health.md |
| ghostit-unavailable-partitions | Redpanda partitions unavailable | critical | pipeline-health.md |
| ghostit-target-down | Metrics target down | critical | pipeline-health.md |
| ghostit-group-no-members | Required consumer group has no members | critical | pipeline-health.md |
| ghostit-redpanda-disk | Redpanda disk below 15 percent free | warning | storage-and-disk.md |
| ghostit-disk-free-20pct | Disk space low (below 20% free) | warning | storage-and-disk.md |
| ghostit-disk-free-10pct | Disk space critical (below 10% free) | critical | storage-and-disk.md |
| ghostit-parquet-200gb | Parquet storage exceeds 200GB | warning | storage-and-disk.md |
| ghostit-query-p99-50ms | P99 query latency on /events/history exceeds 50ms | warning | storage-and-disk.md |
| ghostit-ch-rejected-inserts | ClickHouse rejected inserts | critical | storage-and-disk.md |
| ghostit-ch-parts | ClickHouse partition has many parts | warning | storage-and-disk.md |
| ghostit-telemetry-silent | No events stored for 10 minutes | critical | service-state.md |
| ghostit-endpoint-silent | Endpoint has not checked in for 5 minutes | warning | service-state.md |
| ghostit-command-stuck | Signed command open for over 10 minutes | warning | service-state.md |
| ghostit-approval-waiting | Approval waiting over an hour | warning | service-state.md |
| ghostit-canary-hit | Canary decoy touched | critical | service-state.md |
| ghostit-gcrf-unhealthy | GCRF recovery failed or escalated | critical | service-state.md |
| ghostit-exporter-query-failing | Exporter query failing | warning | service-state.md |
| ghostit-event-files-unshipped | Event files are not shipped to ClickHouse | warning | pipeline-health.md |
| ghostit-event-ship-stale | Event shipping check has not run | warning | pipeline-health.md |
| ghostit-event-ship-failed | Event shipping run failed | warning | pipeline-health.md |
| ghostit-agent-shedding-high | Agent is shedding a high share of standard events | warning | pipeline-health.md |
| ghostit-agent-drops-stale | Agent drop metrics have not been written | warning | pipeline-health.md |
| ghostit-pg-retention-stale | PostgreSQL retention has not run | warning | pipeline-health.md |
| ghostit-telemetry-loss-reported | Endpoint reported lost telemetry | warning | telemetry-loss-monitor.md |
| ghostit-telemetry-endpoint-unknown | Endpoint telemetry state unknown | warning | telemetry-loss-monitor.md |
| ghostit-telemetry-monitor-not-ok | Loss monitor cannot read stored rows | warning | telemetry-loss-monitor.md |
| ghostit-telemetry-monitor-stale | Loss monitor stopped updating | warning | telemetry-loss-monitor.md |
| ghostit-pg-retention-failed | PostgreSQL retention run failed | warning | pipeline-health.md |
| ghostit-pg-retention-backlog | PostgreSQL retention is behind | warning | pipeline-health.md |
| ghostit-objstore-retention-stale | Object-store retention has not run | warning | pipeline-health.md |
| ghostit-objstore-retention-failed | Object-store retention run failed | warning | pipeline-health.md |
