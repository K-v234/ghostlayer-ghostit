#!/usr/bin/env bash
# Ships Parquet event files that are not yet in ClickHouse (the live archive writers only try once, inline, so a ClickHouse or
# PostgreSQL outage leaves files unshipped) and writes metrics for the exporter: unshipped file count and age, last run ok, timestamp.
# Run by the ghostit-event-ship timer (root). Safe to run by hand: a lock allows one run at a time.
set -u
C=${SHIP_CONTAINER:-ghostit-archive-writer}; PG=${PG_CONTAINER:-ghostlayer-ghostit-postgres-1}; PD=${PROM_DIR:-/etc/ghostit/metrics}
umask 022
exec 9>"${LOCK_FILE:-/run/ghostit-event-ship.lock}"; flock -n 9 || { echo "another catch-up is running"; exit 0; }
out=$(timeout 150 docker exec "$C" python -m event_shipper once </dev/null 2>&1); rc=$?
echo "$out" | grep -v -i -E 'password|token|secret' | tail -3 | cut -c1-200
q=$(docker exec "$PG" psql -U ghostit -d ghostit -At -F ' ' -c "SELECT count(*), coalesce(extract(epoch FROM now() - min(partition_hour)), 0)::bigint FROM event_files WHERE state IN ('pending', 'failed')" </dev/null 2>/dev/null)
read -r n age <<<"$q"
ts=$(date +%s)
if [ -d "$PD" ] && [ -w "$PD" ]; then
  if [[ "${n:-x}" =~ ^[0-9]+$ ]] && [[ "${age:-x}" =~ ^[0-9]+$ ]]; then
    ok=1; [ "$rc" = 0 ] || ok=0
    printf '# HELP ghostit_event_files_unshipped Parquet event files not yet shipped to ClickHouse (pending or failed)\n# TYPE ghostit_event_files_unshipped gauge\nghostit_event_files_unshipped %s\n# HELP ghostit_event_files_oldest_unshipped_age_seconds Age of the oldest unshipped file hour\n# TYPE ghostit_event_files_oldest_unshipped_age_seconds gauge\nghostit_event_files_oldest_unshipped_age_seconds %s\n# HELP ghostit_event_ship_last_run_ok 1 if the last catch-up ran cleanly and the catalogue was readable\n# TYPE ghostit_event_ship_last_run_ok gauge\nghostit_event_ship_last_run_ok %s\n# HELP ghostit_event_ship_check_timestamp_seconds Unix time of the last catch-up\n# TYPE ghostit_event_ship_check_timestamp_seconds gauge\nghostit_event_ship_check_timestamp_seconds %s\n' "$n" "$age" "$ok" "$ts" > "$PD/events.prom.tmp"
  else
    printf '# HELP ghostit_event_ship_last_run_ok 1 if the last catch-up ran cleanly and the catalogue was readable\n# TYPE ghostit_event_ship_last_run_ok gauge\nghostit_event_ship_last_run_ok 0\n# HELP ghostit_event_ship_check_timestamp_seconds Unix time of the last catch-up\n# TYPE ghostit_event_ship_check_timestamp_seconds gauge\nghostit_event_ship_check_timestamp_seconds %s\n' "$ts" > "$PD/events.prom.tmp"
  fi
  mv -f "$PD/events.prom.tmp" "$PD/events.prom"
fi
exit "$rc"
