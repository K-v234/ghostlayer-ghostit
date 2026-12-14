#!/usr/bin/env bash
# Encrypted PostgreSQL backup with an automatic restore test (roadmap 6.4). Run from cron every 6 hours.
#   1. dump the live database (custom format), encrypt it (AES-256, key file outside the backup folder),
#   2. restore the decrypted copy into a throwaway database (ghostit_restore_test) and compare row counts per table,
#   3. keep the newest GHOST_BACKUP_KEEP files (default 28), delete the rest.
# A backup only counts once step 2 has passed; a failed run leaves no file and exits 1 (the cron log shows why).
# The key file ($GHOST_BACKUP_KEY, default ~/.ghostit-backup.key) is created on first run and never printed. Without it the
# backups cannot be read: keep a copy of the key somewhere OFF this machine. Backups on this machine's own disk do not
# survive losing the machine: copy the folder off-host too (see docs/backup-restore.md).
set -u
DEST="${GHOST_BACKUP_DIR:-$HOME/ghostit-backups}"
KEYF="${GHOST_BACKUP_KEY:-$HOME/.ghostit-backup.key}"
KEEP="${GHOST_BACKUP_KEEP:-28}"
PG="${GHOST_PG_CONTAINER:-ghostlayer-ghostit-postgres-1}"
RDB=ghostit_restore_test
exec 9>/tmp/ghostit-backup.lock
flock -n 9 || exit 0
log() { echo "$(date -Is) $*"; }
fail() { log "BACKUP FAILED: $*"; rm -f "${tmp:-/nonexistent}"; docker exec "$PG" psql -U ghostit -d postgres -qc "DROP DATABASE IF EXISTS $RDB" </dev/null >/dev/null 2>&1; exit 1; }
umask 077
mkdir -p "$DEST" && chmod 700 "$DEST" || fail "cannot create $DEST"
if [ ! -s "$KEYF" ]; then
  head -c 48 /dev/urandom | base64 > "$KEYF" && chmod 600 "$KEYF" || fail "cannot create the key file"
  log "created the backup key file $KEYF: store a copy of it off this machine"
fi
counts() {   # name|rows for every table of the public schema (exact counts)
  docker exec "$PG" psql -U ghostit -d "$1" -At -c "SELECT table_name || '|' || (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from %I.%I', table_schema, table_name), false, true, '')))[1]::text FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY 1" </dev/null
}
t0=$(date +%s)
before=$(counts ghostit) || fail "cannot read the live database"
[ -n "$before" ] || fail "the live database has no tables"
ts=$(date -u +%Y%m%dT%H%M%SZ)
out="$DEST/ghostit-$ts.dump.enc"; tmp="$out.part"
docker exec "$PG" pg_dump -U ghostit -d ghostit -Fc --no-owner </dev/null 2>/dev/null | openssl enc -aes-256-cbc -pbkdf2 -salt -pass "file:$KEYF" > "$tmp"
ps=("${PIPESTATUS[@]}")
[ "${ps[0]}" = 0 ] && [ "${ps[1]}" = 0 ] && [ -s "$tmp" ] || fail "pg_dump or encryption failed"
docker exec "$PG" psql -U ghostit -d postgres -qc "DROP DATABASE IF EXISTS $RDB" </dev/null >/dev/null || fail "cannot reset $RDB"
docker exec "$PG" psql -U ghostit -d postgres -qc "CREATE DATABASE $RDB" </dev/null >/dev/null || fail "cannot create $RDB"
openssl enc -d -aes-256-cbc -pbkdf2 -pass "file:$KEYF" < "$tmp" | docker exec -i "$PG" pg_restore -U ghostit -d "$RDB" --no-owner --exit-on-error >/dev/null 2>&1
ps=("${PIPESTATUS[@]}")
[ "${ps[0]}" = 0 ] && [ "${ps[1]}" = 0 ] || fail "the restore test could not restore the dump"
after=$(counts "$RDB") || fail "cannot read the restored copy"
bad=$(join -t'|' -a1 -e MISSING -o 0,1.2,2.2 <(printf '%s\n' "$before") <(printf '%s\n' "$after") | awk -F'|' '{ b=$2+0; r=$3; if (r=="MISSING" || r+0 < b - (b/100 > 2 ? b/100 : 2)) print $1 " live=" $2 " restored=" $3 }')
docker exec "$PG" psql -U ghostit -d postgres -qc "DROP DATABASE IF EXISTS $RDB" </dev/null >/dev/null
[ -z "$bad" ] || fail "restored copy differs from the live database: $(echo "$bad" | tr '\n' ';')"
mv "$tmp" "$out" && chmod 600 "$out" || fail "cannot finalise the backup file"
ls -1t "$DEST"/ghostit-*.dump.enc 2>/dev/null | tail -n +$((KEEP + 1)) | xargs -r rm -f
tables=$(printf '%s\n' "$before" | wc -l); rows=$(printf '%s\n' "$before" | awk -F'|' '{s+=$2} END {print s+0}')
log "backup ok: $(basename "$out") $(du -h "$out" | cut -f1), $tables tables, $rows rows, restore test passed, $(( $(date +%s) - t0 )) s, kept $(ls -1 "$DEST"/ghostit-*.dump.enc | wc -l)"
