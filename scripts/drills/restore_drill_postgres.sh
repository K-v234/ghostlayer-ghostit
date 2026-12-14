main() {
  cd ~/ghostlayer-ghostit || return 1
  PGX() { docker exec ghostlayer-ghostit-postgres-1 psql -U ghostit -d "$1" -At -c "$2" </dev/null; }
  now() { date +%s.%N; }
  el() { awk -v a="$1" -v b="$2" 'BEGIN{printf "%.1f s", b-a}'; }
  K="$HOME/.ghostit-backup.key"
  [ -s "$K" ] || { echo "ABORT: backup key file missing or empty"; return 1; }
  echo "== backups on this disk (newest 5)"
  ls -l --time-style=long-iso ~/ghostit-backups/*.dump.enc 2>/dev/null | tail -5 | awk '{print $5, $6, $7, $8}'
  L=$(ls -t ~/ghostit-backups/*.dump.enc 2>/dev/null | head -1)
  [ -n "$L" ] || { echo "ABORT: no backup found"; return 1; }
  echo "using: $(basename "$L"), $(du -h "$L" | cut -f1), age $(( ($(date +%s) - $(stat -c %Y "$L")) / 60 )) minutes"
  echo "last lines of the backup log:"; tail -3 ~/tr/backup.log 2>/dev/null | cut -c1-160
  echo "== live database size: $(PGX postgres "SELECT pg_size_pretty(pg_database_size('ghostit'))")"
  T=$(mktemp -d); F="$T/restore.dump"
  t0=$(now)
  openssl enc -d -aes-256-cbc -pbkdf2 -pass file:"$K" < "$L" > "$F" 2>/dev/null || { echo "ABORT: decrypt failed"; rm -f "$F"; return 1; }
  t1=$(now)
  echo "decrypted: $(du -h "$F" | cut -f1) in $(el $t0 $t1); entries in the dump: $(docker exec -i ghostlayer-ghostit-postgres-1 pg_restore -l < "$F" | grep -vc '^;')"
  PGX postgres "DROP DATABASE IF EXISTS ghostit_drill_test" >/dev/null
  PGX postgres "CREATE DATABASE ghostit_drill_test" >/dev/null || { rm -f "$F"; return 1; }
  t2=$(now)
  docker exec -i ghostlayer-ghostit-postgres-1 pg_restore -U ghostit -d ghostit_drill_test --no-owner --exit-on-error < "$F" > "$T/restore.log" 2>&1
  rc=$?
  t3=$(now)
  echo "pg_restore exit code: $rc in $(el $t2 $t3)"
  [ "$rc" = 0 ] || { echo "restore errors:"; head -5 "$T/restore.log" | cut -c1-160; }
  rm -f "$F"
  Q="SELECT table_name||' '||(xpath('/row/c/text()', query_to_xml(format('select count(*) as c from %I.%I', table_schema, table_name), false, true, '')))[1]::text FROM information_schema.tables WHERE table_schema='public' AND table_type='BASE TABLE' ORDER BY 1"
  PGX ghostit "$Q" > "$T/live.txt"; PGX ghostit_drill_test "$Q" > "$T/restored.txt"
  echo "tables: live $(wc -l < "$T/live.txt"), restored $(wc -l < "$T/restored.txt")"
  echo "tables whose row counts differ (live changed after the backup; table live restored):"
  join -j1 <(sort "$T/live.txt") <(sort "$T/restored.txt") | awk '$2 != $3 {print "  " $1, $2, $3}' | head -15
  echo "tables missing in the restored copy: $(comm -23 <(cut -d' ' -f1 "$T/live.txt" | sort) <(cut -d' ' -f1 "$T/restored.txt" | sort) | wc -l)"
  echo "key tables restored: proposals=$(PGX ghostit_drill_test "SELECT count(*) FROM isolation_proposals") outcomes=$(PGX ghostit_drill_test "SELECT count(*) FROM response_outcomes") incidents=$(PGX ghostit_drill_test "SELECT count(*) FROM incidents") (live: $(PGX ghostit "SELECT count(*) FROM isolation_proposals") / $(PGX ghostit "SELECT count(*) FROM response_outcomes") / $(PGX ghostit "SELECT count(*) FROM incidents"))"
  PGX postgres "DROP DATABASE ghostit_drill_test" >/dev/null && echo "throwaway database dropped"
  echo "== timing: decrypt $(el $t0 $t1), restore $(el $t2 $t3), together $(el $t0 $t3)"
}
main
