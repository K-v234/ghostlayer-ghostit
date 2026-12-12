#!/bin/bash
# Credentials come from the environment (or ./.env): GHOST_API_KEY. Nothing secret is stored in this file.
# §15 healing-abuse drill (live): a second real fault inside the capsule cooldown must NOT be repaired until the cooldown has passed.
set -u
mkdir -p /tmp/dr; REPO=$HOME/ghostlayer-ghostit; cd "$REPO" || exit 1
PASS=0; FAIL=0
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
set -a; . ./.env; set +a
eval "$(grep -E '^(REPO|PKI|BPF)=' ~/agent_cmd_e2e.sh)"
start_agent() {
  sudo pkill -x ghost-agent; sleep 2
  sudo rm -rf /tmp/agent-outbox-v2 /tmp/agent-control-state
  sudo env GHOST_TRANSPORT=grpc GHOST_BPF_OBJ="$BPF" \
    GHOST_GW_URL=https://localhost:9443 GHOST_GW_DOMAIN=localhost \
    GHOST_GW_CA=$PKI/ca.crt GHOST_GW_CERT=$PKI/agents/customer-test-001__vm-test.crt GHOST_GW_KEY=$PKI/agents/customer-test-001__vm-test.key \
    GHOST_OUTBOX_DIR=/tmp/agent-outbox-v2 GHOST_CONTROL_URL=https://localhost:9444 \
    GHOST_COMMAND_TRUST=$REPO/control/trust/command_trust.json GHOST_CONTROL_STATE_DIR=/tmp/agent-control-state \
    GHOST_IGNORE_CGROUPS_FILE=/etc/ghostit/ignored_cgroups.list \
    GHOST_API_KEY="${GHOST_API_KEY:?set GHOST_API_KEY in the environment (or ./.env) before running}" GHOST_CUSTOMER_ID=customer-test-001 RUST_LOG=info GHOST_FAULT_DETACH_AFTER_S=20 \
    timeout -s KILL 1500 $REPO/agent/rust/target/debug/ghost-agent --interactive > "$1" 2>&1 &
  sleep 12
  pgrep -x ghost-agent >/dev/null
}
real_commits() { PSQL "select count(*) from gcrf_recoveries where resource like 'endpoint:%' and started_at > '$T0' and simulated = false and state = 'committed'"; }

echo "== 1. command channel preflight needs an agent: start agent #1 (fault after 20 s)"
T0=$(PSQL "select now()")
start_agent /tmp/agent_abuse1.log && ok "agent #1 running, fault armed" || { bad "agent #1 did not start"; exit 1; }
PING=$(docker exec -w /app ghostit-gcrf python -c "from gcrf.executor import CommandChannel; ch = CommandChannel.from_env(); print('NOKEY' if ch is None else ch.send('customer-test-001','vm-test','ping',{'echo':'d3'},wait_s=40))" 2>&1 | tail -1)
case "$PING" in NOKEY*|*Error*|*error*|*Traceback*|"") echo "ABORT: command channel does not work: $PING"; exit 1;; esac
ok "command channel works"
echo "== 2. GCRF autonomy ON (GCRF container only)"
printf 'services:\n  gcrf:\n    environment:\n      GHOSTIT_AUTONOMOUS_ACTIONS_ENABLED: "true"\n' > /tmp/dr/act.yml
docker compose $ARGS -f /tmp/dr/act.yml up -d --no-deps --force-recreate gcrf >/dev/null 2>&1; sleep 8
docker logs --tail 40 ghostit-gcrf 2>&1 | grep -q "ACTIONS ENABLED" && ok "GCRF restarted with actions enabled" || { bad "GCRF did not start with actions enabled"; exit 1; }
echo "== 3. fault #1: wait for the FIRST committed repair (about 3-5 min)"
for i in $(seq 1 56); do
  sleep 15; C=$(real_commits); echo "  $(date +%T) committed repairs so far: ${C:-?}"
  [ "${C:-0}" -ge 1 ] 2>/dev/null && break
done
[ "${C:-0}" -ge 1 ] 2>/dev/null && ok "first repair committed" || { bad "first repair never committed"; exit 1; }
echo "== 4. fault #2 immediately, INSIDE the 300 s cooldown: restart the agent with the injector again"
start_agent /tmp/agent_abuse2.log && ok "agent #2 running, second fault armed" || { bad "agent #2 did not start"; exit 1; }
echo "== 5. waiting for GCRF to handle fault #2: it must wait out the cooldown, then repair (expect about 6-9 min after the first commit)"
for i in $(seq 1 48); do
  sleep 15; C=$(real_commits); echo "  $(date +%T) committed repairs so far: ${C:-?}"
  [ "${C:-0}" -ge 2 ] 2>/dev/null && break
done
echo "== 6. evidence"
echo "-- restart_collector commands:"; PSQL "select created_at, status from commands where tenant_id='customer-test-001' and endpoint_id='vm-test' and kind='restart_collector' and created_at > '$T0' order by created_at"
echo "-- GCRF log lines about the cooldown:"; docker logs --since 30m ghostit-gcrf 2>&1 | grep -iE 'cooldown|denied|admit' | cut -c1-170 | tail -6
GAP=$(PSQL "select coalesce(round(extract(epoch from (max(created_at) - min(created_at)))), 0) from commands where tenant_id='customer-test-001' and endpoint_id='vm-test' and kind='restart_collector' and created_at > '$T0'")
NCMD=$(PSQL "select count(*) from commands where tenant_id='customer-test-001' and endpoint_id='vm-test' and kind='restart_collector' and created_at > '$T0'")
echo "restart_collector commands: $NCMD; gap between first and last: ${GAP} s (cooldown is 300 s)"
case "$NCMD" in 2) ;; *) echo "note: expected exactly 2 restart commands, saw $NCMD" ;; esac
if [ "${NCMD:-0}" -ge 2 ] 2>/dev/null && [ "${GAP%%.*}" -ge 295 ] 2>/dev/null; then ok "the second repair waited out the cooldown (${GAP} s >= 295 s)"; else bad "cooldown not respected or second repair never happened (gap ${GAP} s, commands ${NCMD})"; fi
[ "${C:-0}" -ge 2 ] 2>/dev/null && ok "after the cooldown GCRF repaired fault #2 normally (it delays, it does not block forever)" || bad "fault #2 was never repaired after the cooldown"
echo "== RESULT: $PASS passed, $FAIL failed"
