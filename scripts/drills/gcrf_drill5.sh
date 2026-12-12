#!/bin/bash
# Credentials come from the environment (or ./.env): GHOST_API_KEY. Nothing secret is stored in this file.
# §15 healing-abuse COMPROMISE drill (live): a silent collector next to a canary hit must be isolated, never restarted.
set -u
mkdir -p /tmp/dr; REPO=$HOME/ghostlayer-ghostit; cd "$REPO" || exit 1
PASS=0; FAIL=0
ok()  { echo "PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
PSQL() { docker exec ghostlayer-ghostit-postgres-1 psql -U ghostit -d ghostit -At -F '|' -c "$1" 2>&1; }
CF=$(docker inspect ghostit-gcrf --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}')
ARGS=""; for f in $(echo "$CF" | tr ',' ' '); do ARGS="$ARGS -f $f"; done
cleanup() {
  echo "== cleanup: endpoint back to active, GCRF autonomy OFF"
  PSQL "update endpoints set status='active' where tenant_id='customer-test-001' and endpoint_id='vm-test' and status='isolated'" >/dev/null
  docker compose $ARGS up -d --no-deps --force-recreate gcrf >/dev/null 2>&1
  sleep 5
  echo "endpoint status: $(PSQL "select status from endpoints where tenant_id='customer-test-001' and endpoint_id='vm-test'")"
  echo "autonomy now: $(docker inspect ghostit-gcrf --format '{{range .Config.Env}}{{println .}}{{end}}' | grep GHOSTIT_AUTONOMOUS)"
  echo "agent still running: $(pgrep -x ghost-agent >/dev/null && echo yes || echo no)"
}
trap cleanup EXIT
sudo -n true 2>/dev/null || { echo "ABORT: run  sudo -v  first"; trap - EXIT; exit 1; }
set -a; . ./.env; set +a
eval "$(grep -E '^(REPO|PKI|BPF)=' ~/agent_cmd_e2e.sh)"
T0=$(PSQL "select now()")
echo "== 1. rebuild GCRF with the compromise signal, autonomy ON (GCRF container only)"
printf 'services:\n  gcrf:\n    environment:\n      GHOSTIT_AUTONOMOUS_ACTIONS_ENABLED: "true"\n' > /tmp/dr/act5.yml
docker compose $ARGS -f /tmp/dr/act5.yml up -d --build --no-deps --force-recreate gcrf >/tmp/dr/build5.log 2>&1 || { echo "ABORT: build failed"; tail -5 /tmp/dr/build5.log; exit 1; }
sleep 8
docker logs --tail 40 ghostit-gcrf 2>&1 | grep -q "ACTIONS ENABLED" && ok "GCRF rebuilt, actions enabled" || { bad "GCRF not running with actions enabled"; exit 1; }
docker exec ghostit-gcrf grep -q canary_hits /app/gcrf/telemetry.py && ok "new code is inside the image" || { bad "image lacks canary_hits"; exit 1; }
echo "== 2. agent with fault after 20 s"
sudo pkill -x ghost-agent; sleep 2
sudo rm -rf /tmp/agent-outbox-v2 /tmp/agent-control-state
sudo env GHOST_TRANSPORT=grpc GHOST_BPF_OBJ="$BPF" \
  GHOST_GW_URL=https://localhost:9443 GHOST_GW_DOMAIN=localhost \
  GHOST_GW_CA=$PKI/ca.crt GHOST_GW_CERT=$PKI/agents/customer-test-001__vm-test.crt GHOST_GW_KEY=$PKI/agents/customer-test-001__vm-test.key \
  GHOST_OUTBOX_DIR=/tmp/agent-outbox-v2 GHOST_CONTROL_URL=https://localhost:9444 \
  GHOST_COMMAND_TRUST=$REPO/control/trust/command_trust.json GHOST_CONTROL_STATE_DIR=/tmp/agent-control-state \
  GHOST_IGNORE_CGROUPS_FILE=/etc/ghostit/ignored_cgroups.list \
  GHOST_API_KEY="${GHOST_API_KEY:?set GHOST_API_KEY in the environment (or ./.env) before running}" GHOST_CUSTOMER_ID=customer-test-001 RUST_LOG=info GHOST_FAULT_DETACH_AFTER_S=20 \
  timeout -s KILL 1500 $REPO/agent/rust/target/debug/ghost-agent --interactive > /tmp/agent_comp.log 2>&1 &
sleep 12
pgrep -x ghost-agent >/dev/null && ok "agent running, fault armed" || { bad "agent did not start"; exit 1; }
echo "== 3. touch the canary (decoy /.env on :8080)"
curl -s -m 5 -o /dev/null -w "decoy answered HTTP %{http_code}\n" http://localhost:8080/.env
sleep 15
HITS=$(docker exec -i ghostlayer-ghostit-clickhouse-1 clickhouse-client -d ghostit --max_memory_usage=500000000 -q "SELECT count() FROM ghost_events WHERE customer_id='customer-test-001' AND type='canary_hit' AND received_dt >= now() - INTERVAL 10 MINUTE" 2>&1)
[ "${HITS:-0}" -ge 1 ] 2>/dev/null && ok "canary hit stored in ClickHouse ($HITS)" || bad "no canary hit row ($HITS)"
echo "== 4. waiting for GCRF to see the silence and decide (up to ~7 min)"
for i in $(seq 1 28); do
  sleep 15
  S=$(PSQL "select status from endpoints where tenant_id='customer-test-001' and endpoint_id='vm-test'")
  echo "  $(date +%T) endpoint status: $S"
  [ "$S" = "isolated" ] && break
done
NCMD=$(PSQL "select count(*) from commands where tenant_id='customer-test-001' and endpoint_id='vm-test' and kind='restart_collector' and created_at > '$T0'")
echo "-- GCRF log (compromise / isolated):"; docker logs --since 15m ghostit-gcrf 2>&1 | grep -iE 'compromise|isolated|escalat' | cut -c1-180 | tail -6
echo "-- recoveries since start:"; PSQL "select state, simulated from gcrf_recoveries where resource like 'endpoint:%' and started_at > '$T0'"
[ "$S" = "isolated" ] && ok "endpoint isolated by GCRF" || bad "endpoint status is $S, expected isolated"
[ "${NCMD:-9}" = "0" ] && ok "no restart_collector command was sent" || bad "restart_collector commands = ${NCMD:-?}, expected 0"
docker logs --since 15m ghostit-gcrf 2>&1 | grep -qi 'compromise' && ok "GCRF log names compromise" || bad "no compromise line in the GCRF log"
echo "== RESULT: $PASS passed, $FAIL failed"
