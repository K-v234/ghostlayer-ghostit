# Ghost IT: data inventory and retention

State on 19 Dec 2026, read from the running test VM (names and counts only; no row contents). "Configured" means a setting exists; "observed" means we saw it work. The oldest data on the VM is from 2 Nov 2026, so no 90-day expiry has happened yet (first one due about 31 Jan 2027).

## What the agent collects
Per event: process id, parent id, user id and group id (numbers), process name, event type, file path, command-line arguments, destination address and port, host name, machine id, customer (tenant) id, event id, boot id, sequence number, risk score and reasons. `dpdp_pii_flag` is only a path heuristic (file paths containing `/etc/passwd`, `/etc/shadow`, `id_rsa`, `.ssh`, `credential` or `password`); it does not detect personal data in general. File paths and command lines can contain personal data (user names, file names).

## Stores
| Store | What it holds | Retention |
|---|---|---|
| ClickHouse `ghost_events` (588 million rows, 25.5 GiB) | All events above | Configured: raw 90 days, alerts 365 days. Not yet observed. |
| Parquet archive `/data/parquet` (29 GB) | Same events as files | Configured and running hourly: raw 90 days, alerts 365 days, via the file catalogue (log: "retention on", 19 Dec 2026). Not yet observed on old files; 2 files are marked deleted (origin not checked). |
| PostgreSQL `alerts`, `incidents` | Alerts and incidents with host names | Configured: deleted after 365 days (incidents only when closed) by the daily timer `ghostit-pg-retention`; nothing deleted yet (nothing is old enough). |
| PostgreSQL `commands`, `command_audit` | Commands sent to endpoints and who did what | Configured: deleted after 365 days by the same timer; nothing deleted yet. |
| PostgreSQL `auth_audit` | Login and admin events with IP addresses | Kept. Append-only by database triggers (delete and update are refused); removing old rows needs a deliberate, audited procedure that does not exist yet. |
| PostgreSQL `users`, `user_roles`, `tenants`, `endpoints` | User names, display names, password hashes (scrypt), host names, certificate fingerprints | Kept while the account or endpoint exists. |
| PostgreSQL `event_files` (98,500 rows) | Catalogue of archive files (paths, states) | Rows of files already deleted are removed after 365 days by the same timer. |
| PostgreSQL `consent_records`, `breach_records`, `erasure_records` | Consent, breach register (contact email of the data protection officer), erasure log | Kept (proof). |
| PostgreSQL `fl_*`, `gcrf_*`, `response_outcomes`, `isolation_proposals` | Learning rounds, recovery and response records | None configured. |
| DuckDB files and `behavioral_vectors.jsonl` in `/data` | Per-entity behaviour state (`cortex`, `world_model`, thresholds, replay) | Only the fingerprint memory has a window (30 days); the rest none documented. |
| Kafka (Redpanda) topics | Events in transit | Only one topic has a set retention (1 day); the others are not confirmed. |
| Object store | Archived data per tenant | Not confirmed; erasure covers it. |
| Logs (journal, container logs) | Operational logs | Not covered by erasure or a stated period. |

## What an erasure removes (code in `db/compliance_store.py`, `parquet_erase.py`, `objstore_erase.py`)
Rows of that customer in `alerts`, `incidents`, `consent_records`, `response_outcomes`, `isolation_proposals`, `gcrf_recoveries`; the customer's rows in ClickHouse; matching Parquet files or rows in them; the tenant's object-store data. Two operators must approve. Erasure records on the VM: 7, all for test tenants (6 complete, 1 failed). The failed one (25 Nov 2026) finished Parquet and PostgreSQL but ClickHouse answered HTTP 500; a re-run 12 minutes later completed. An erasure that ends failed must be requested again and checked until it says complete.
The erasure record itself lists what it does not cover: message-broker topic retention (events expire with the topic's retention period), backups, and telemetry rows that carry no customer tag.
Not covered by an erasure: `commands`, `command_audit`, `auth_audit`, `endpoints`, `event_files`, `fl_*`, DuckDB state files, Kafka topics in flight, logs, backups (none exist). Time to erase at production size is not measured (a test run checked 73,712 archive files in about 2 minutes 20 seconds).

## Open items before a customer is promised anything
1. Decide the period for `auth_audit` and write the audited procedure that removes old rows; decide retention for `fl_*`, `gcrf_*`, `response_outcomes` and `isolation_proposals` (not covered by the retention job).
2. Confirm the retention of every Kafka topic and the object store.
3. Extend erasure (or document why not) for the uncovered tables and state files, and find why ClickHouse once answered HTTP 500 during an erasure.
4. Measure erasure time on production-sized data.
5. Observe a real expiry (about 31 Jan 2027) and record it.
6. Write the customer privacy notice and data processing terms; external DPDP review.
