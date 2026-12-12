#!/bin/bash
# Credentials come from the environment: GHOST_API_KEY and, for the GCRF drills, GCRF_DRILL_PASS. Nothing secret is stored in this file.
# §15 GCRF COMMITTED-PATH drill (live). Real fault: the debug agent's built-in injector detaches the eBPF collector once
# (the agent stays alive, telemetry goes silent). Expected: GCRF detects, probes (collector_up=false), matches the signed capsule,
# takes a lease, sends restart_collector, verification passes (attached + fresh telemetry + channel roundtrip), state = committed.
set -u
mkdir -p /tmp/dr; REPO=$HOME/ghostlayer-ghostit; cd "$REPO" || exit 1
PASS="${GCRF_DRILL_PASS:?set GCRF_DRILL_PASS in the environment before running}" FAIL=0
ok()  { echo "PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
PSQL() { docker exec ghostlayer-ghostit-postgres-1 psql -U ghostit -d ghostit -At -F '|' -c "$1" 2>&1; }
CF=$(docker inspect ghostit-gcrf --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}')
ARGS=""; for f in $(echo "$CF" | tr ',' ' '); do ARGS="$ARGS -f $f"; done
cleanup() {
  echo "== cleanup: GCRF autonomy back to OFF"
  docker compose $ARGS up -d --no-deps --force-recreate gcrf >/dev/null 2>&1
  sleep 5
  echo "autonomy now: $(docker inspect ghostit-gcrf --format '{{range .Config.Env}}{{println .}}{{end}}' | grep GHOSTIT_AUTONOMOUS)"
  echo "agent still running: $(pgrep -x ghost-agent >/dev/null && echo yes || echo no)"
}
trap cleanup EXIT
sudo -n true 2>/dev/null || { echo "ABORT: run  sudo -v  first"; trap - EXIT; exit 1; }

echo "== 0. restart the agent with the fault injector (detach 90 s after the collector first attaches)"
set -a; . ./.env; set +a
eval "$(grep -E '^(REPO|PKI|BPF)=' ~/agent_cmd_e2e.sh)"
sudo pkill -x ghost-agent; sleep 2
sudo rm -rf /tmp/agent-outbox-v2 /tmp/agent-control-state
sudo env GHOST_TRANSPORT=grpc GHOST_BPF_OBJ="$BPF" \
  GHOST_GW_URL=https://localhost:9443 GHOST_GW_DOMAIN=localhost \
  GHOST_GW_CA=$PKI/ca.crt GHOST_GW_CERT=$PKI/agents/customer-test-001__vm-test.crt GHOST_GW_KEY=$PKI/agents/customer-test-001__vm-test.key \
  GHOST_OUTBOX_DIR=/tmp/agent-outbox-v2 GHOST_CONTROL_URL=https://localhost:9444 \
  GHOST_COMMAND_TRUST=$REPO/control/trust/command_trust.json GHOST_CONTROL_STATE_DIR=/tmp/agent-control-state \
  GHOST_IGNORE_CGROUPS_FILE=/etc/ghostit/ignored_cgroups.list \
  GHOST_API_KEY="${GHOST_API_KEY:?set GHOST_API_KEY in the environment before running}" GHOST_CUSTOMER_ID=customer-test-001 RUST_LOG=info GHOST_FAULT_DETACH_AFTER_S=90 \
  timeout -s KILL 1500 $REPO/agent/rust/target/debug/ghost-agent --interactive > /tmp/agent_fault.log 2>&1 &
sleep 15
pgrep -x ghost-agent >/dev/null && ok "agent running with the fault injector armed (90 s)" || { bad "agent did not start; see /tmp/agent_fault.log"; exit 1; }

echo "== 1. command channel preflight (signed ping through GCRF's own channel)"
PING=$(docker exec -w /app ghostit-gcrf python -c "from gcrf.executor import CommandChannel; ch = CommandChannel.from_env(); print('NOKEY' if ch is None else ch.send('customer-test-001','vm-test','ping',{'echo':'drill2'},wait_s=40))" 2>&1 | tail -1)
echo "ping result: $PING"
case "$PING" in NOKEY*|*Error*|*error*|*Traceback*|"") echo "ABORT: the command channel does not work; nothing was changed."; exit 1;; esac
ok "command channel works end to end"

echo "== 2. GCRF autonomy ON (GCRF container only)"
printf 'services:\n  gcrf:\n    environment:\n      GHOSTIT_AUTONOMOUS_ACTIONS_ENABLED: "true"\n' > /tmp/dr/act.yml
docker compose $ARGS -f /tmp/dr/act.yml up -d --no-deps --force-recreate gcrf >/dev/null 2>&1
sleep 8
docker logs --tail 40 ghostit-gcrf 2>&1 | grep -q "ACTIONS ENABLED" && ok "GCRF restarted with actions enabled" || { bad "GCRF did not start with actions enabled"; exit 1; }
T0=$(PSQL "select now()")
echo "== 3. waiting: fault fires ~90 s after attach, then silence threshold 120 s + 2 polls (expect 5-8 min, max 14)"
ROW=""
for i in $(seq 1 56); do
  sleep 15
  ROW=$(PSQL "select state||'|'||simulated||'|'||left(reason,90) from gcrf_recoveries where resource like 'endpoint:%' and started_at > '$T0' and simulated = false order by started_at desc limit 1")
  echo "  $(date +%T) last real recovery: ${ROW:-none yet}"
  case "$ROW" in committed*|rolled*|isolated*|escalat*|failed*|aborted*) break;; esac
done
echo "== 4. evidence"
PSQL "select state, simulated, attempt, left(reason,100), left(stages::text,1400) from gcrf_recoveries where resource like 'endpoint:%' and started_at > '$T0' order by started_at"
echo "-- commands sent since the start:"; PSQL "select kind, status from commands where tenant_id='customer-test-001' and endpoint_id='vm-test' and created_at > '$T0' order by created_at"
echo "-- agent log:"; grep -E "FAULT|restart|attached|detach" /tmp/agent_fault.log | cut -c1-170 | tail -8
grep -q "FAULT INJECTION" /tmp/agent_fault.log && ok "the fault was injected (collector detached by the agent's own injector)" || bad "no fault was injected"
case "$ROW" in
  "") bad "GCRF never acted within 14 minutes" ;;
  committed*) ok "GCRF COMMITTED the repair: detached collector restarted and verified (attached + fresh telemetry + channel roundtrip)" ;;
  *) bad "recovery ended as: ${ROW%%|*} (see the stages above)" ;;
esac
sleep 20
N=$(docker exec ghostlayer-ghostit-clickhouse-1 clickhouse-client -d ghostit -q "SELECT count() FROM ghost_events WHERE customer_id='customer-test-001' AND machine_id='vm-test' AND received_dt > now() - INTERVAL 60 SECOND" 2>&1 | tail -1)
case "$N" in ''|*[!0-9]*) bad "could not count recent events: $N" ;; 0) bad "no events from the endpoint in the last 60 s" ;; *) ok "telemetry flowing again: $N events in the last 60 s" ;; esac
echo "== RESULT: $PASS passed, $FAIL failed"
