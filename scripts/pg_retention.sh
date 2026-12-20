#!/usr/bin/env bash
# Ghost IT PostgreSQL retention. Deletes rows past their retention period, in small batches.
#   pg_retention.sh              dry run: counts rows past retention, deletes nothing
#   pg_retention.sh --apply      delete (the daily timer runs this) and write /etc/ghostit/metrics/pg_retention.prom
#   pg_retention.sh --selftest   prove the batching on a scratch table (no real table is touched)
# Periods (days, each 90 or more; default 365): GHOST_PG_RETENTION_{ALERTS,INCIDENTS,COMMANDS,COMMAND_AUDIT,EVENT_FILES}_DAYS
# In scope: alerts, incidents (closed only), commands, command_audit, event_files (rows already marked deleted), gcrf_recoveries (finished), fl_events.
# Kept on purpose (audit, legal or model lineage records, all small): see docs/DATA_RETENTION.md.
# NOT in scope on purpose: auth_audit. It is append-only (triggers refuse DELETE and UPDATE) so the log of logins and admin
# actions cannot be edited. Removing old rows needs a separate, deliberate and audited procedure, never a timer.
# ClickHouse and the Parquet archive have their own retention (90 days raw, 365 days alerts).
set -u
PGC="${GHOST_PG_CONTAINER:-ghostlayer-ghostit-postgres-1}"
BATCH="${GHOST_PG_RETENTION_BATCH:-2000}"
MAX_BATCHES="${GHOST_PG_RETENTION_MAX_BATCHES:-200}"
MDIR="${GHOST_METRICS_DIR:-/etc/ghostit/metrics}"
NAMES=(alerts incidents commands command_audit event_files gcrf_recoveries fl_events)
declare -A COND DEL OVER

q() { docker exec "$PGC" psql -U ghostit -d ghostit -At -v ON_ERROR_STOP=1 -c "$1" </dev/null; }
days() { [[ "$2" =~ ^[0-9]{1,5}$ ]] && [ "$2" -ge 90 ] || { echo "ERROR: $1 must be a number of days, 90 or more (got '$2')"; return 1; }; }

purge() {   # table, condition -> prints the number deleted, or ERR
  local t="$1" c="$2" total=0 n=0 i=0
  while [ "$i" -lt "$MAX_BATCHES" ]; do
    n=$(q "WITH d AS (DELETE FROM $t WHERE ctid IN (SELECT ctid FROM $t WHERE $c LIMIT $BATCH) RETURNING 1) SELECT count(*) FROM d" 2>/dev/null)
    [[ "$n" =~ ^[0-9]+$ ]] || { echo ERR; return 1; }
    total=$((total + n)); i=$((i + 1))
    [ "$n" -lt "$BATCH" ] && break
    sleep 0.2
  done
  echo "$total"
}

write_metrics() {
  local ok="$1" t
  if ! { [ -d "$MDIR" ] && [ -w "$MDIR" ]; }; then echo "metrics: $MDIR is not writable, not written"; return 0; fi
  local tmp; tmp=$(mktemp "$MDIR/.pg_retention.XXXXXX") || return 0
  {
    echo "# HELP ghostit_pg_retention_last_run_ok 1 if the last retention run finished without errors"
    echo "# TYPE ghostit_pg_retention_last_run_ok gauge"
    echo "ghostit_pg_retention_last_run_ok $ok"
    echo "ghostit_pg_retention_check_timestamp_seconds $(date +%s)"
    for t in "${NAMES[@]}"; do
      echo "ghostit_pg_retention_deleted_last_run{table=\"$t\"} ${DEL[$t]:-0}"
      echo "ghostit_pg_retention_overdue_rows{table=\"$t\"} ${OVER[$t]:-0}"
    done
  } > "$tmp"
  chmod 644 "$tmp"; mv -f "$tmp" "$MDIR/pg_retention.prom"
}

selftest() {
  local del left rc=0
  q "drop table if exists zz_retention_selftest; create table zz_retention_selftest(at timestamptz not null); insert into zz_retention_selftest select now() - interval '200 days' from generate_series(1,5000); insert into zz_retention_selftest select now() from generate_series(1,10)" >/dev/null || { echo "selftest: could not create the scratch table"; return 1; }
  del=$(purge zz_retention_selftest "at < now() - interval '90 days'")
  left=$(q "select count(*) from zz_retention_selftest")
  q "drop table if exists zz_retention_selftest" >/dev/null
  echo "selftest: deleted $del (expected 5000), left $left (expected 10), batch $BATCH"
  [ "$del" = 5000 ] && [ "$left" = 10 ] && echo "selftest: OK" || { echo "selftest: FAILED"; rc=1; }
  return $rc
}

main() {
  local APPLY=0 SELF=0 a t
  for a in "$@"; do case "$a" in --apply) APPLY=1 ;; --selftest) SELF=1 ;; *) sed -n '2,5p' "$0"; return 2 ;; esac; done
  local A="${GHOST_PG_RETENTION_ALERTS_DAYS:-365}" I="${GHOST_PG_RETENTION_INCIDENTS_DAYS:-365}" C="${GHOST_PG_RETENTION_COMMANDS_DAYS:-365}" CA="${GHOST_PG_RETENTION_COMMAND_AUDIT_DAYS:-365}" E="${GHOST_PG_RETENTION_EVENT_FILES_DAYS:-365}"
  days alerts "$A" && days incidents "$I" && days commands "$C" && days command_audit "$CA" && days event_files "$E" || return 2
  local GR="${GHOST_PG_RETENTION_GCRF_RECOVERIES_DAYS:-365}" FE="${GHOST_PG_RETENTION_FL_EVENTS_DAYS:-365}"
  days gcrf_recoveries "$GR" && days fl_events "$FE" || return 2
  local LOCK=/run/ghostit-pg-retention.lock; [ "$(id -u)" = 0 ] || LOCK="/tmp/ghostit-pg-retention-$(id -u).lock"
  exec 9>"$LOCK"; flock -n 9 || { echo "another run is in progress"; return 0; }
  if [ "$(q 'select 1' 2>/dev/null)" != 1 ]; then echo "ERROR: PostgreSQL does not answer"; [ "$APPLY" = 1 ] && write_metrics 0; return 1; fi
  [ "$SELF" = 1 ] && { selftest; return $?; }
  COND[alerts]="ts < now() - interval '$A days'"
  COND[incidents]="closed AND created_at < now() - interval '$I days'"
  COND[commands]="created_at < now() - interval '$C days'"
  COND[command_audit]="at < now() - interval '$CA days'"
  COND[gcrf_recoveries]="finished_at IS NOT NULL AND finished_at < now() - interval '$GR days'"
  COND[fl_events]="at < now() - interval '$FE days'"
  COND[event_files]="state = 'deleted' AND partition_hour < now() - interval '$E days'"
  local total=0 bad=0 n r
  echo "retention: alerts $A d, incidents (closed) $I d, commands $C d, command_audit $CA d, event_files (deleted) $E d; gcrf_recoveries (finished) $GR d, fl_events $FE d; auth_audit kept (append-only)"
  for t in "${NAMES[@]}"; do
    if [ "$APPLY" = 1 ]; then
      r=$(purge "$t" "${COND[$t]}"); if [ "$r" = ERR ]; then echo "  $t: ERROR while deleting"; bad=$((bad + 1)); DEL[$t]=0; else DEL[$t]=$r; echo "  $t: deleted $r"; fi
    fi
    n=$(q "select count(*) from $t where ${COND[$t]}" 2>/dev/null); [[ "$n" =~ ^[0-9]+$ ]] || { n=0; bad=$((bad + 1)); }
    OVER[$t]=$n; total=$((total + n))
    [ "$APPLY" = 1 ] || echo "  $t: $n rows past retention"
  done
  echo "TOTAL overdue rows: $total"
  if [ "$APPLY" = 1 ]; then
    if [ "$bad" = 0 ]; then write_metrics 1; else write_metrics 0; fi
    return $((bad > 0))
  fi
  return 0
}
main "$@"
