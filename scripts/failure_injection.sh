#!/usr/bin/env bash
# Failure injection on the running stack (Phase 8): stops one dependency at a time, starts it again and proves the pipeline recovers by itself.
# Per test it prints: recovery time, empty 10 s ingest buckets during the outage, size of the catch-up burst, containers whose restart count changed.
# Recovery means: 23 containers up, none unhealthy, no consumer group without members, dashboard health 200, events flowing.
# Stops at the first test that does not recover (nothing is repaired automatically). Exit 0 only if every test recovered.
# Usage: scripts/failure_injection.sh      (real outages on the live stack; GCRF should be in simulation)
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd); cd "$ROOT" || exit 1
set -a; . ./.env; set +a
R=()
CH() { docker exec -e CLICKHOUSE_PASSWORD="$GHOST_CH_PASSWORD" ghostlayer-ghostit-clickhouse-1 clickhouse-client -u ghostit -d ghostit --max_memory_usage=1000000000 -q "$1" </dev/null 2>/dev/null; }
groups_missing() { curl -s --get --data-urlencode 'query=count(redpanda_kafka_consumer_group_consumers < 1) or vector(0)' http://127.0.0.1:9090/api/v1/query | python3 -c 'import json,sys; r=json.load(sys.stdin)["data"]["result"]; print(r[0]["value"][1] if r else "?")' 2>/dev/null; }
snap() { docker inspect -f '{{.Name}} {{.RestartCount}}' $(docker ps -aq) 2>/dev/null | sort; }
recovered() {
  local n u g d f
  n=$(docker ps -q | wc -l); u=$(docker ps -f health=unhealthy -q | wc -l)
  [ "$n" = 23 ] && [ "$u" = 0 ] || return 1
  g=$(groups_missing); [ "$g" = 0 ] || return 1
  d=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8001/api/health); [ "$d" = 200 ] || return 1
  f=$(CH "SELECT count() FROM ghost_events WHERE received_dt > now() - INTERVAL 30 SECOND"); [ "${f:-0}" -gt 0 ] 2>/dev/null || return 1
  return 0
}
inject() {   # name container outage_seconds
  local name=$1 cn=$2 out=$3 T0 TS i REC
  echo "=== $name: stop $cn for $out s"
  recovered || { echo "  ABORT: stack is not healthy before the test"; R+=("$name|not run (stack unhealthy before)"); return 1; }
  snap > /tmp/fi.before
  T0=$(date +%s)
  docker stop -t 30 "$cn" >/dev/null || { echo "  could not stop $cn"; R+=("$name|could not stop"); return 1; }
  sleep "$out"
  docker start "$cn" >/dev/null || { echo "  could not start $cn"; R+=("$name|could not start"); return 1; }
  TS=$(date +%s)
  REC=""
  for i in $(seq 1 36); do
    sleep 10
    if recovered; then REC=$(( $(date +%s) - TS )); break; fi
  done
  if [ -z "$REC" ]; then
    echo "  NOT RECOVERED within 360 s: containers $(docker ps -q | wc -l), unhealthy $(docker ps -f health=unhealthy -q | wc -l), groups without members $(groups_missing)"
    R+=("$name|NOT RECOVERED"); return 1
  fi
  echo "  recovered $REC s after the start (outage $(( TS - T0 )) s)"
  sleep 60
  CH "SELECT toUInt32(toStartOfInterval(received_dt, INTERVAL 10 SECOND)) AS b, count() FROM ghost_events WHERE received_dt >= now() - INTERVAL $(( $(date +%s) - T0 + 60 )) SECOND GROUP BY b ORDER BY b FORMAT TSV" | python3 -c '
import sys, statistics
t0 = int(sys.argv[1]); ts = int(sys.argv[2]); end = int(sys.argv[3])
d = {}
for l in sys.stdin:
    p = l.split()
    if len(p) == 2: d[int(p[0])] = int(p[1])
b0 = t0 // 10 * 10
pre = [d.get(b, 0) for b in range(b0 - 40, b0, 10)]
normal = statistics.median(pre) if pre else 0
during = [d.get(b, 0) for b in range(b0, ts // 10 * 10 + 10, 10)]
empty = sum(1 for v in during if v == 0)
after = [d.get(b, 0) for b in range(ts // 10 * 10 + 10, end // 10 * 10, 10)]
mx = max(after) if after else 0
print("  ingest: normal about %d per 10 s; empty 10 s buckets from stop to start: %d of %d; biggest bucket after start: %d (%.1fx normal)" % (normal, empty, len(during), mx, (mx / normal if normal else 0)))
' "$T0" "$TS" "$(date +%s)"
  snap > /tmp/fi.after
  local ch; ch=$(diff /tmp/fi.before /tmp/fi.after | grep '^>' | sed 's/^> //' | tr '\n' ';')
  echo "  restart counts changed: ${ch:-none}"
  recovered && echo "  still healthy after 60 s" || { echo "  NOT healthy after 60 s"; R+=("$name|recovered, then unhealthy"); return 1; }
  R+=("$name|recovered in $REC s; outage $(( TS - T0 )) s; restarts changed: ${ch:-none}")
  return 0
}
rc=0
for t in "Postgres|ghostlayer-ghostit-postgres-1|30" "ClickHouse|ghostlayer-ghostit-clickhouse-1|60" "Redpanda|ghostit-redpanda|45" "Gateway|ghostit-gateway|60"; do
  IFS='|' read -r n c s <<<"$t"
  inject "$n" "$c" "$s" || { rc=1; break; }
  sleep 90
done
echo; echo "===== summary ====="
for r in "${R[@]}"; do echo "  ${r%%|*}  ->  ${r#*|}"; done
echo "containers: $(docker ps -q | wc -l)   unhealthy: $(docker ps -f health=unhealthy -q | wc -l)   consumer groups without members: $(groups_missing)"
echo "gcrf actions enabled (must be false): $(docker exec ghostit-gcrf printenv GCRF_ACTIONS_ENABLED 2>/dev/null)"
exit $rc
