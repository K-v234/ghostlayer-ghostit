# Archive replication (OPS-04)

The archive writers put Parquet files under the `ghostit-data` volume. Replication copies each **closed** hour folder to the object store (encrypted with your archive key, read back and checked) so the archive survives losing the platform disk. `scripts/parquet_prune.sh` deletes local folders only after they are replicated.

Before this change nothing ran the replicator unless a person did. Now a systemd timer runs it hourly.

## One-time setup (platform VM, as root)
1. Object store is up (`docker-compose.objstore.yml`) and `/etc/ghostit/objstore/s3.json` and `/etc/ghostit/objstore/archive.key` (32 bytes) exist. Keep an offline copy of the key; without it the copies cannot be read.
2. Build the replicator image once: `docker build -t ghostit-replicator -f archive-replicator/Dockerfile .` (it is based on the archive-writer image, so build that first).
3. `sudo mkdir -p /var/lib/ghostit-replication` (the timer runs as root; for a manual run as yourself, `chown` it to your user)
4. Try a dry run: `scripts/archive_replicate.sh` (no `--apply`) and read the last lines (`mode: DRY RUN ... errors: 0`).
5. Install the timer (repo at /opt/ghostit, or edit the path in the unit):
   `sudo cp scripts/systemd/ghostit-archive-replicate.* /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl enable --now ghostit-archive-replicate.timer`

## Checking it works
- `systemctl list-timers ghostit-archive-replicate.timer` shows the next run.
- `journalctl -u ghostit-archive-replicate.service -n 30` ends with `mode: APPLY ... errors: 0` and a `lag:` line.
- `cat /var/lib/ghostit-replication/lag.json`: `pending` should stay near 0 and `alert` false. A line starting `ALERT replication lag` means closed folders are waiting longer than 3 hours.
- A failed run leaves the unit in `failed` state (`systemctl --failed`).

## What this does not do
- It copies to the object store on the same Docker host unless you set `GHOST_REPL_ENDPOINT` (an off-host target); a copy on the same disk is not a backup. Use the off-host settings in the header of `scripts/archive_replicate.sh`.
- It has not been run by me against a live store; do the dry run first.
