# Data retention

What each store keeps, for how long, and what is kept on purpose. Checked 20 Dec 2026.

## Deleted automatically

| Store | Data | Kept | How |
|---|---|---|---|
| ClickHouse `ghost_events` | raw events | 90 days | table TTL |
| ClickHouse `ghost_events` | alert rows | 365 days | table TTL |
| Parquet archive | hourly files | same periods as ClickHouse | archive writer |
| Postgres | `alerts`, `incidents` (closed only), `commands`, `command_audit`, `event_files` (rows already marked deleted), `gcrf_recoveries` (finished only), `fl_events` | 365 days each (minimum 90) | daily `scripts/pg_retention.sh` |
| Kafka `ghost.alerts.v1` | alerts | 30 days | topic setting |
| Kafka `ghost.alerts.deception.v1` | raw deception alerts | 7 days | topic setting |
| Kafka `ghost.events.v1` | events | 7 days | topic setting |
| Kafka `ghost.events.v2` | events | 1 day or 10 GiB | topic setting |
| Kafka `ghost.events.critical.v2` | critical events | 3 days or 5 GiB | topic setting |
| Kafka `ghost.events.supplemental.v1` | supplemental events | 1 day | topic setting |

The Postgres periods are set with `GHOST_PG_RETENTION_<TABLE>_DAYS` (ALERTS, INCIDENTS, COMMANDS, COMMAND_AUDIT, EVENT_FILES, GCRF_RECOVERIES, FL_EVENTS). The job refuses a period under 90 days.
Nothing in ClickHouse or the Parquet archive has reached its expiry yet; the first expiry is about 31 Jan 2027.

## Kept on purpose

| Table | Why |
|---|---|
| `auth_audit` | append-only (database triggers refuse DELETE and UPDATE); removing old rows needs a separate, deliberate and audited procedure, never a timer |
| `erasure_records`, `breach_records`, `consent_records` | data-protection records that may have to be shown to an auditor |
| `approvals`, `isolation_proposals`, `response_outcomes` | record of who approved which response and what it did; `commands` points to `approvals` and `response_outcomes` points to `isolation_proposals`, so they are removed together or not at all |
| `fl_rounds`, `fl_models`, `fl_updates`, `fl_privacy`, `fl_clients` | model lineage and privacy accounting |
| `gcrf_capsules`, `gcrf_breakers`, `gcrf_leases`, `detector_state` | current state of the response and detection services |
| `tenants`, `users`, `roles`, `user_roles`, `role_permissions`, `endpoints`, `policies` | configuration |

On 20 Dec 2026 each of these was under 300 kB. Revisit when any one passes 100 MB.

## Open

- The object store keeps the Parquet replica (one bucket, `ghostit-archive`, 30.8 GB on 20 Dec 2026). `db/objstore_retention.py` (run by `scripts/objstore_retention.sh`, daily timer `ghostit-objstore-retention` at about 03:40) deletes every version of an object once its hour is older than the archive writer's periods: raw 90 days, alerts 365 days (`GHOST_RETENTION_RAW_DAYS`, `GHOST_RETENTION_ALERT_DAYS`, minimum 7), together with that hour's manifest. It refuses to run when more than half of all versions would go, it never touches a key that does not match the archive layout, and it does not bypass a governance lock (`--lock-days`, default none). The first real expiry is about 31 Jan 2027. Alerts `ghostit-objstore-retention-stale` and `ghostit-objstore-retention-failed` watch it.
- Backups: PostgreSQL is backed up every 6 hours (encrypted, restore-tested on every run); the newest 28 files (7 days) are kept on the same disk, and one manual copy was made to a USB drive on 14 Dec 2026. ClickHouse, the Parquet archive, the object store, Grafana and Redpanda data are not backed up, and there is no automatic off-host copy. So backup retention is 7 days, PostgreSQL only.
