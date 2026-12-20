#!/usr/bin/env bash
# Part J: what happens to the platform when PostgreSQL is gone for 60 seconds. No sudo needed.
# PostgreSQL is stopped cleanly for 60 s while events keep arriving, then started again. A trap starts it again if this script is interrupted.
# Observed and recorded (not a pass or fail): whether ClickHouse keeps receiving rows during the outage (it pauses: the Parquet copy is written first and the
# catalogue entry waits for PostgreSQL), and which containers are down or unhealthy during it.
# Checks: the gateway keeps running; PostgreSQL answers again; 23 containers running and none unhealthy after the catch-up; no container restarted by itself;
# no hole: the rows received during the outage are stored after the catch-up (at least 30 percent of the normal per-minute rate); events flow afterwards.
main() {
  cd "$(dirname "$0")/../.." || return 1
  local PG=ghostlayer-ghostit-postgres-1 CH=ghostlayer-ghostit-clickhouse-1 GW=ghostit-gateway fails=0 CHP
  CHP=$(grep '^GHOST_CH_PASSWORD=' .env | cut -d= -f2-)
  pass() { echo "PASS|$1|$2"; }
  fail() { echo "FAIL|$1|$2"; fails=$((fails + 1)); }
  CHQ() { docker exec -e CLICKHOUSE_PASSWORD="$CHP" "$CH" clickhouse-client -u ghostit -d ghostit --max_memory_usage=1000000000 -q "$1" </dev/null 2>/dev/null; }
  rows() { CHQ "SELECT count() FROM ghost_events WHERE received_dt > now() - INTERVAL $1 SECOND"; }
  nrun() { docker ps --format '{{.Names}}' | wc -l; }
  nunh() { docker ps --filter health=unhealthy --format '{{.Names}}' | wc -l; }
  { [ "$(nrun)" = 23 ] && [ "$(nunh)" = 0 ] && [ "$(systemctl is-active ghostit-agent)" = active ]; } || { echo "ABORT: the platform is not healthy before the test"; return 1; }
  [ "$(rows 60)" -gt 0 ] 2>/dev/null || { echo "ABORT: no events are flowing before the test"; return 1; }
  local base10 per_min t0
  base10=$(CHQ "SELECT count() FROM ghost_events WHERE received_dt > now() - INTERVAL 10 MINUTE"); per_min=$(( ${base10:-0} / 10 ))
  echo "normal rate before the test: $per_min rows per minute"
  [ "$per_min" -gt 0 ] || { echo "ABORT: no baseline"; return 1; }
  docker inspect -f '{{.Name}} {{.RestartCount}}' $(docker ps -q) | sort > /tmp/partj.rc.before
  trap "docker start $PG >/dev/null 2>&1" EXIT INT TERM
  t0=$(CHQ "SELECT now()")
  echo "stopping $PG for 60 s (clean stop) at ClickHouse time $t0"
  docker stop -t 30 "$PG" >/dev/null || { echo "ABORT: could not stop PostgreSQL"; return 1; }
  local gw_ok=0 flow=0 i n g
  for i in 1 2 3 4 5 6; do
    sleep 10
    n=$(rows 15); g=$(docker inspect -f '{{.State.Status}}' "$GW")
    echo "  t+$((i * 10))s: events in the last 15 s: ${n:-?}, gateway $g, containers running $(nrun)"
    [ "$g" = running ] && gw_ok=$((gw_ok + 1))
    [ "${n:-0}" -gt 0 ] 2>/dev/null && flow=$((flow + 1))
  done
  echo "  INFO|not running during the outage: $(docker ps -a --filter status=exited --filter status=restarting --format '{{.Names}}' | tr '\n' ' ')"
  echo "  INFO|unhealthy during the outage: $(docker ps --filter health=unhealthy --format '{{.Names}}' | tr '\n' ' ')"
  if [ "$flow" -le 2 ]; then echo "  INFO|ClickHouse ingestion paused during the outage ($flow of 6 samples had new rows); see the no-hole check below"; else echo "  INFO|ClickHouse ingestion continued during the outage ($flow of 6 samples had new rows)"; fi
  docker start "$PG" >/dev/null || { echo "FAILED to start PostgreSQL: run docker start $PG"; return 1; }
  local ready=0
  for i in $(seq 1 24); do docker exec "$PG" pg_isready -U ghostit </dev/null >/dev/null 2>&1 && { ready=1; break; }; sleep 5; done
  echo "PostgreSQL started; waiting for the catch-up (up to 6 minutes)"
  local win=0
  for i in $(seq 1 12); do
    sleep 30
    win=$(CHQ "SELECT count() FROM ghost_events WHERE received_dt >= toDateTime('$t0') AND received_dt < toDateTime('$t0') + INTERVAL 60 SECOND"); win=${win:-0}
    echo "  after $((i * 30)) s: rows stored for the outage window: $win (normal minute: $per_min)"
    [ $((win * 10)) -ge $((per_min * 3)) ] && break
  done
  docker inspect -f '{{.Name}} {{.RestartCount}}' $(docker ps -q) | sort > /tmp/partj.rc.after
  local changed; changed=$(diff /tmp/partj.rc.before /tmp/partj.rc.after | grep '^>' | sed 's/^> //' | tr '\n' ';')
  [ "$gw_ok" = 6 ] && pass "the gateway kept running through the whole outage" "6 of 6 samples" || fail "the gateway kept running through the whole outage" "$gw_ok of 6 samples"
  [ "$ready" = 1 ] && pass "PostgreSQL answers again after the restart" "" || fail "PostgreSQL answers again after the restart" "not ready after 2 minutes"
  [ "$(nrun)" = 23 ] && [ "$(nunh)" = 0 ] && pass "23 containers running and none unhealthy after the catch-up" "" || fail "23 containers running and none unhealthy after the catch-up" "running $(nrun), unhealthy $(nunh)"
  [ -z "$changed" ] && pass "no container restarted by itself" "" || fail "no container restarted by itself" "$changed"
  [ $((win * 10)) -ge $((per_min * 3)) ] && pass "no hole: the rows received during the outage were stored after the catch-up" "$win rows in the window, normal minute $per_min" || fail "no hole: the rows received during the outage were stored after the catch-up" "$win rows in the window, normal minute $per_min"
  [ "$(rows 60)" -gt 0 ] 2>/dev/null && pass "events are flowing after the outage" "$(rows 60) rows in 60 s" || fail "events are flowing after the outage" "no rows"
  rm -f /tmp/partj.rc.before /tmp/partj.rc.after
  echo "RESULT: $((6 - fails)) passed, $fails failed"
  [ "$fails" = 0 ]
}
main "$@"
