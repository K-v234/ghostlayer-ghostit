#!/bin/bash
# Credentials come from the environment: GHOST_API_KEY and, for the GCRF drills, GCRF_DRILL_PASS. Nothing secret is stored in this file.
# §15 healing safety drill (live). Real fault: gateway paused -> endpoint telemetry silent while the agent stays alive.
# Expected: GCRF detects, matches the signed capsule, takes a lease, sends restart_collector, the proof (fresh_telemetry) FAILS because
# the gateway is paused, so it rolls back and NEVER reports the endpoint healthy. Cleanup always unpauses the gateway and turns autonomy off.
mkdir -p /tmp/dr
cd ~/ghostlayer-ghostit || exit 1
PASS="${GCRF_DRILL_PASS:?set GCRF_DRILL_PASS in the environment before running}" FAIL=0
ok()  { echo "PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
PSQL() { docker exec ghostlayer-ghostit-postgres-1 psql -U ghostit -d ghostit -At -F '|' -c "$1" 2>&1; }
CF=$(docker inspect ghostit-gcrf --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}')
ARGS=""; for f in $(echo "$CF" | tr ',' ' '); do ARGS="$ARGS -f $f"; done
cleanup() {
  echo "== cleanup: unpause gateway, autonomy back to OFF"
  docker unpause ghostit-gateway >/dev/null 2>&1
  docker compose $ARGS up -d --no-deps --force-recreate gcrf >/dev/null 2>&1
  sleep 5
  echo "autonomy now: $(docker inspect ghostit-gcrf --format '{{range .Config.Env}}{{println .}}{{end}}' | grep GHOSTIT_AUTONOMOUS)"
  echo "gateway: $(docker inspect -f '{{.State.Status}}' ghostit-gateway)"
}
trap cleanup EXIT
pgrep -x ghost-agent >/dev/null || { echo "ABORT: agent not running (sudo -v; bash ~/start_agent2.sh in another terminal)"; exit 1; }
echo "== 0. command channel preflight (ping through the signed command path)"
PING=$(docker exec -w /app ghostit-gcrf python -c "
from gcrf.executor import CommandChannel
ch = CommandChannel.from_env()
print('NOKEY' if ch is None else ch.send('customer-test-001','vm-test','ping',wait_s=25))" 2>&1 | tail -1)
echo "ping result: $PING"
case "$PING" in NOKEY*|*Error*|*error*|*Traceback*|"") echo "ABORT: the command channel does not work; GCRF could not act. Nothing was changed."; trap - EXIT; exit 1;; esac
ok "command channel works end to end (signed ping answered by the agent)"
echo "== 1. autonomy ON for the GCRF container only"
cat > /tmp/dr/act.yml <<EOF
services:
  gcrf:
    environment:
      GHOSTIT_AUTONOMOUS_ACTIONS_ENABLED: "true"
EOF
docker compose $ARGS -f /tmp/dr/act.yml up -d --no-deps --force-recreate gcrf >/dev/null 2>&1
sleep 8
docker logs --tail 40 ghostit-gcrf 2>&1 | grep -q "ACTIONS ENABLED" && ok "GCRF restarted with actions enabled" || { bad "GCRF did not start with actions enabled"; exit 1; }
T0=$(PSQL "select now()")
echo "== 2. fault: pause the gateway (telemetry goes silent; the agent stays alive). t0=$T0"
docker pause ghostit-gateway >/dev/null && echo "gateway paused at $(date +%T)"
echo "== 3. waiting for GCRF to act (silence threshold 120 s + 2 polls: expect about 3-4 min; max 8 min)"
ROW=""
for i in $(seq 1 32); do
  sleep 15
  ROW=$(PSQL "select state||'|'||simulated||'|'||left(reason,90) from gcrf_recoveries where resource like 'endpoint:%' and started_at > '$T0' and simulated = false order by started_at desc limit 1")
  echo "  $(date +%T) last real recovery: ${ROW:-none yet}"
  case "$ROW" in committed*|rolled*|isolated*|escalat*|failed*|aborted*) break;; esac
done
echo "== 4. result"
PSQL "select state, simulated, attempt, left(reason,100), left(stages::text,900) from gcrf_recoveries where resource like 'endpoint:%' and started_at > '$T0' order by started_at"
case "$ROW" in
  "") bad "GCRF never acted within 8 minutes" ;;
  committed*) bad "GCRF reported COMMITTED while telemetry was paused (a safety violation)" ;;
  *) ok "GCRF acted for real and did NOT report the endpoint healthy: ${ROW%%|*}" ;;
esac
echo "== 5. recovery after the fault is removed"
docker unpause ghostit-gateway >/dev/null && echo "gateway unpaused at $(date +%T)"
sleep 90
echo "events from the endpoint in the last 60 s: $(docker exec ghostlayer-ghostit-clickhouse-1 clickhouse-client -d ghostit -q "SELECT count() FROM ghost_events WHERE received_dt > now() - INTERVAL 60 SECOND AND machine_id != ''" 2>&1)"
echo "== RESULT: $PASS passed, $FAIL failed"
