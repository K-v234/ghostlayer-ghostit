# Telemetry loss monitor (Workstream A), off by default

What it does: reads the stored `telemetry_loss` rows and the newest event time per endpoint (two read-only ClickHouse SELECTs) and writes
`ghost_telemetry.prom` into the exporter's text-file directory (`/etc/ghostit/metrics` on the host, served by the observability exporter).
The rules in `observability/alerts.yml` (group `ghostit-telemetry-loss`) read those metrics. The gateway, agents, detectors and response path
are not touched; nothing here is an action.

Start (owner step, on a host or container that can reach ClickHouse; the password comes from the environment and is never printed):

    GHOST_CH_HOST=... GHOST_CH_PASSWORD=... python3 -m telemetry.loss_monitor_live --textfile-dir /etc/ghostit/metrics --interval 60

`--once` writes the file once and exits (0 when ClickHouse was readable, 1 otherwise). Nothing starts it by default; a deployment that never
runs it has none of these metrics and none of these alerts fire.

States per endpoint (the same rules as `telemetry/loss.py`):
- `LOSS_REPORTED`: the agent reported lost events (a report is sent only when something was lost). The stored telemetry of that endpoint is incomplete for the period; the counters show which stage lost them.
- `UNKNOWN`: no recent events and no report. Silence is not proof of no loss: it is also what a dead agent or broken delivery looks like.
- `NO_LOSS_REPORTED_WHILE_ALIVE`: events are arriving and no loss was reported. This is NOT "no loss": a lost report or a loss the agent cannot see looks the same.
Pressure counters (for example `critical_waits`) are shown, never counted as loss. A report whose counters cannot be read is counted in `ghost_telemetry_unreadable_reports`, never treated as zero.

Monitor health: `ghost_telemetry_monitor_ok 0` means ClickHouse could not be read (no endpoint series are written then, so a dead monitor never
looks like a healthy fleet). The file holds the worst 60 endpoints (the exporter reads at most 64 KiB); the rest are counted in
`ghost_telemetry_monitor_endpoints_omitted`. `TelemetryMonitorStale` fires when the file stops being updated.

Limits: Alertmanager routing is not configured in this repo, so the alerts show in Prometheus and Grafana until a receiver is wired. Loss
rows older than 7 days are not read. The Windows sequence-gap and Linux restart-jump analysis (`telemetry.loss.gap_profile`) is separate and not
part of this monitor. Evidence class: offline-tested only; not yet run against the live ClickHouse.

## Notification path (Grafana)

Prometheus has no Alertmanager here, so the four Prometheus rules only show in the Prometheus UI. The same four conditions are also provisioned as Grafana rules in `observability/grafana/provisioning/alerting/telemetry_loss.yml` (uids `ghostit-telemetry-*`, folder "Ghost IT Alerts"). Grafana sends them to the existing contact point `ghostit-ops-webhook`, which posts to the dashboard API `/api/alerts/grafana` with the bearer token, so they appear in the dashboard alert log. Grafana reads the file when it starts: `docker restart ghostit-grafana`. If Grafana does not start after the change, remove the file and restart again. No email or chat destination is configured; that needs a contact point added by the owner.
