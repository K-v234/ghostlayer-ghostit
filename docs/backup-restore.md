# Backup and restore (PostgreSQL)

What is covered today
- PostgreSQL (`ghostit`): incidents, isolation proposals and outcomes, tenants, endpoints, command audit, approvals, erasure records. Backed up every 6 hours by `scripts/backup_postgres.sh` (cron), encrypted with AES-256, kept as the newest 28 files in `~/ghostit-backups`.
- Every run proves itself: the dump is decrypted, restored into a throwaway database (`ghostit_restore_test`) and its row counts per table are compared with the live database. A run that fails leaves no backup file and writes `BACKUP FAILED: ...` to `~/tr/backup.log`.

What is NOT covered yet (decisions pending)
- ClickHouse events: they can be rebuilt by re-shipping the Parquet archive; no separate backup exists.
- The Parquet archive and object store volumes, Grafana data, Redpanda data.
- Keys and the HSM have their own procedures (`~/tr/dr_backup*.sh`), not part of this job.
- Off-host copy: `scripts/ops/offhost_copy.sh` now exists (see `docs/runbooks/backup-and-rebuild.md`) but has to be run, and the ssh path tested once against a real second host; `scripts/ops/rebuild_readiness.sh` shows whether it has been done. Until then the backups sit on the same disk as the database. Copy `~/ghostit-backups` to another machine or storage as well; until that is done, losing the VM disk loses the backups.

The key
- `~/.ghostit-backup.key` is created on the first run and never printed by the script. Without it no backup can be read. Keep a copy somewhere off this machine (a password manager, for example). Do not store it in the repository or next to the backups.

Objectives (honest status)
- Recovery point: at most 6 hours of PostgreSQL changes can be lost (cron interval), as long as the job is running; the VM runs in sessions, so check `~/tr/backup.log` for the last `backup ok` line.
- Recovery time: the automatic restore test of the 52 MB database takes seconds. A restore drill on 14 Dec 2026 (`scripts/drills/restore_drill_postgres.sh`: decrypt the newest backup, restore it into a throwaway database, compare row counts, drop it) took 0.1 s to decrypt and 2.4 s to restore the 53 MB database (3.5 s together); the restored copy had all 31 tables, and the only differences from the live database were more rows in the live one (added after the backup was taken). The extra time of a real restore into the live system (stopping and starting the services that use PostgreSQL) has not been measured; do that during a planned window and write the time here.

Restore into the live system
1. Stop every service that connects to PostgreSQL (dashboard-api, control, gcrf, alert-enricher, the archive writers, and any other that shows a Postgres connection).
2. Decrypt: `openssl enc -d -aes-256-cbc -pbkdf2 -pass file:$HOME/.ghostit-backup.key < ~/ghostit-backups/<file>.dump.enc > /tmp/restore.dump`
3. Keep the damaged database: `docker exec ghostlayer-ghostit-postgres-1 psql -U ghostit -d postgres -c "ALTER DATABASE ghostit RENAME TO ghostit_old"` then `... -c "CREATE DATABASE ghostit"`
4. Restore: `docker exec -i ghostlayer-ghostit-postgres-1 pg_restore -U ghostit -d ghostit --no-owner --exit-on-error < /tmp/restore.dump`
5. Delete `/tmp/restore.dump`, start the services, check the dashboard and `gcrf` logs, then drop `ghostit_old` once everything is confirmed.
