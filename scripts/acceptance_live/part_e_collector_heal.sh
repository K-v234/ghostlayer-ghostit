#!/usr/bin/env bash
# Acceptance part E (roadmap step 18): a controlled collector failure on a REAL agent, healed by GCRF.
# Runs the debug agent (fault injector GHOST_FAULT_DETACH_AFTER_S) as tenant customer-test-002 in its own
# network namespace. GCRF is recreated with actions ON watching only that endpoint, then restored to its
# original configuration (simulation) on exit. Needs: unsealed command keys, part D run once (tenant B cert),
# sudo, the VM helpers in ~/tr and ~/agent_cmd_e2e.sh. Writes ~/tr/acceptance_live_collector_heal.json.
FAILS=0; RES=(); T_START=$(date +%s); BIP=172.18.250.2; TB=customer-test-002; EB=vm-test-b; GCRF_RESTORE=0
rec() { RES+=("$1|$2|$3"); }
check() { if [ "$2" = "$3" ]; then echo "PASS  $1 ($3)"; rec "$1" pass "$3"; else echo "FAIL  $1 (expected $2, got $3)"; rec "$1" fail "expected $2 got $3"; FAILS=$((FAILS+1)); fi; }
has() { if echo "$3" | grep -q "$2"; then echo "PASS  $1"; rec "$1" pass ""; else echo "FAIL  $1"; rec "$1" fail "pattern not found"; FAILS=$((FAILS+1)); fi; }
PG() { docker exec ghostlayer-ghostit-postgres-1 psql -U ghostit -d ghostit -At -c "$1" </dev/null; }
CH() { docker exec -e CLICKHOUSE_PASSWORD="$GHOST_CH_PASSWORD" ghostlayer-ghostit-clickhouse-1 clickhouse-client -u ghostit -d ghostit --max_memory_usage=1000000000 -q "$1" </dev/null; }
report() {
  printf '%s\n' "${RES[@]}" | HEAD_SHA="$(cd ~/ghostlayer-ghostit && git rev-parse --short HEAD)" T_START="$T_START" python3 -c '
import json, os, sys, time
steps = []
for i, l in enumerate([x.rstrip("\n") for x in sys.stdin if x.strip()], 1):
    n, s, d = (l.split("|", 2) + ["", ""])[:3]
    steps.append({"n": i, "name": n, "status": s, "detail": d})
r = {"stage": "2-live-part-E-collector-heal-real-agent", "repo_head": os.environ["HEAD_SHA"], "seconds": int(time.time()) - int(os.environ["T_START"]),
     "summary": {k: sum(1 for s in steps if s["status"] == k) for k in ("pass", "fail")}, "steps": steps,
     "note": "real DEBUG agent (fault injector) as tenant customer-test-002 in its own namespace; GCRF temporarily recreated with actions on and ONLY that endpoint as its resource, then returned to simulation with its original resources; tenant A production agent untouched"}
json.dump(r, open(os.path.expanduser("~/tr/acceptance_live_collector_heal.json"), "w"), indent=2)
print("report written: ~/tr/acceptance_live_collector_heal.json  pass=%d fail=%d" % (r["summary"]["pass"], r["summary"]["fail"]))'
}
teardown_ns() {
  sudo ip netns pids ghostB 2>/dev/null | xargs -r sudo kill 2>/dev/null; sleep 2
  sudo ip netns pids ghostB 2>/dev/null | xargs -r sudo kill -9 2>/dev/null
  sudo ip netns delete ghostB 2>/dev/null; sudo ip link del vethB0 2>/dev/null
  return 0
}
gcrf_recreate() {
  local ARGS="" f
  for f in $(echo "$GCRF_CF" | tr ',' ' '); do [ -f "$f" ] && ARGS="$ARGS -f $f"; done
  [ -n "$1" ] && ARGS="$ARGS -f $1"
  ( cd "$GCRF_WD" && export GCRF_COMMAND_KEY_FILE="$KD/command2.key" GCRF_COMMAND_MLDSA_HOST_FILE="$KD/command2.key.mldsa" \
    && docker compose -p "$GCRF_PJ" $ARGS config -q && docker compose -p "$GCRF_PJ" $ARGS up -d --no-deps --no-build --pull never --force-recreate gcrf ) 2>&1 | grep -v -i 'level=warning' | tail -3
}
cleanup() {
  echo "== cleanup =="
  teardown_ns && echo "debug agent and namespace removed"
  if [ "$GCRF_RESTORE" = 1 ]; then
    gcrf_recreate ""
    sleep 10
    echo "GCRF now: $(docker logs --since 1m ghostit-gcrf 2>&1 | grep 'GCRF started' | tail -1 | cut -c1-160)"
    echo "GCRF_ACTIONS_ENABLED now: $(docker inspect ghostit-gcrf --format '{{range .Config.Env}}{{println .}}{{end}}' | grep GCRF_ACTIONS)"
  fi
  ( cd ~/ghostlayer-ghostit && $RUN python -m control.cli policy $TB ping,report_status,probe_collector --actor p156test 2>&1 | grep -v level=warning | tail -1 )
  echo "ghostit-agent service (tenant A) now: $(systemctl is-active ghostit-agent) (never touched in this run)"
  report
  echo "cleanup done"
}
main() {
  cd ~/ghostlayer-ghostit || return 1
  set -a; . ./.env; set +a
  eval "$(grep -E '^(REPO|PKI|BPF|C|RUN|K)=' ~/agent_cmd_e2e.sh)"
  sudo -v || return 1
  KD=/run/user/$(id -u)/ghostit
  [ -s "$KD/command2.key" ] && [ -s "$KD/command2.key.mldsa" ] || { echo "ABORT: command key not unsealed. Run: bash ~/tr/gcrf_up.sh"; return 1; }
  sudo test -f "$PKI/agents/${TB}__${EB}.crt" || { echo "ABORT: tenant B certificate missing (run part D once first)"; return 1; }
  docker inspect ghostit-gcrf >/dev/null 2>&1 || { echo "ABORT: no ghostit-gcrf container"; return 1; }
  GCRF_CF=$(docker inspect ghostit-gcrf --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}')
  GCRF_WD=$(docker inspect ghostit-gcrf --format '{{index .Config.Labels "com.docker.compose.project.working_dir"}}')
  GCRF_PJ=$(docker inspect ghostit-gcrf --format '{{index .Config.Labels "com.docker.compose.project"}}')
  [ -n "$GCRF_CF" ] && [ -n "$GCRF_WD" ] && [ -n "$GCRF_PJ" ] || { echo "ABORT: compose labels not found"; return 1; }
  ALLOW=$(for n in ghostit-control ghostit-gateway; do docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' $n 2>/dev/null; done | tr ' ' '\n' | grep -E '^[0-9.]+$' | sort -u | paste -sd,)
  GWIP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' ghostit-gateway)
  CIP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' ghostit-control)
  BR=br-$(docker network inspect ghostit-network -f '{{.Id}}' | cut -c1-12)
  ip link show "$BR" >/dev/null 2>&1 && [ -n "$ALLOW" ] || { echo "ABORT: bridge or addresses not found"; return 1; }
  systemctl is-active --quiet ghostit-agent || { echo "ABORT: the production agent service is not active"; return 1; }
  trap cleanup EXIT
  teardown_ns
  echo "== 1. rebuild the debug agent (has the fault injector) =="
  ( cd agent/rust && timeout 900 ~/.cargo/bin/cargo build --locked --offline 2>&1 | tail -2 )
  [ -x agent/rust/target/debug/ghost-agent ] && [ "$(find agent/rust/target/debug/ghost-agent -mmin -30 | wc -l)" = 1 ] && { echo "PASS  debug agent built just now"; rec "debug agent built from the current source" pass ""; } || { echo "FAIL  debug agent not freshly built"; rec "debug agent built from the current source" fail ""; return 1; }
  echo "== tenant A baseline =="
  A_LOG0=$(sudo cat /var/lib/ghostit/agent-control-state/executed.log 2>/dev/null | wc -l)
  [ "$A_LOG0" -gt 0 ] || { echo "ABORT: could not read tenant A command log"; return 1; }
  T0=$(PG "SELECT now()")
  $RUN python -m control.cli policy $TB ping,report_status,probe_collector,restart_collector --actor p156test 2>&1 | grep -v level=warning | tail -1
  echo "== 2. tenant B debug agent in its namespace, fault 60 s after the collector attaches =="
  sudo ip netns add ghostB && sudo ip link add vethB0 type veth peer name vethB1 && sudo ip link set vethB0 master "$BR" && sudo ip link set vethB0 up \
    && sudo ip link set vethB1 netns ghostB && sudo ip netns exec ghostB ip addr add $BIP/16 dev vethB1 && sudo ip netns exec ghostB ip link set vethB1 up \
    && sudo ip netns exec ghostB ip link set lo up && sudo ip netns exec ghostB ip route add default via 172.18.0.1 || { echo "ABORT: namespace setup failed"; return 1; }
  cat > ~/tr/ghostB_dbg_run.sh <<INNER
set -a; . /etc/ghostit/agent.env; set +a
export GHOST_CUSTOMER_ID=$TB GHOST_GW_CA=$PKI/ca.crt GHOST_GW_CERT=$PKI/agents/${TB}__${EB}.crt GHOST_GW_KEY=$PKI/agents/${TB}__${EB}.key
export GHOST_GW_URL=https://$GWIP:9443 GHOST_GW_DOMAIN=localhost GHOST_CONTROL_URL=https://$CIP:9444 GHOST_CONTROL_DOMAIN=localhost
export GHOST_TRANSPORT=grpc GHOST_BPF_OBJ=/opt/ghostit/ghost_agent.bpf.o GHOST_OUTBOX_DIR=/tmp/ghostB/outbox GHOST_CONTROL_STATE_DIR=/tmp/ghostB/state
export GHOST_COMMAND_TRUST=$REPO/control/trust/command_trust.json GHOST_COMMAND_TRUST_ANCHOR=$REPO/control/trust/command_trust.anchor.json
export GHOST_ISOLATION_ALLOW=$ALLOW GHOST_IGNORE_CGROUPS_FILE=/etc/ghostit/ignored_cgroups.list RUST_LOG=info GHOST_FAULT_DETACH_AFTER_S=60
mkdir -p /tmp/ghostB/outbox /tmp/ghostB/state
exec ip netns exec ghostB unshare --uts sh -c 'hostname ghost-b-vm; exec $REPO/agent/rust/target/debug/ghost-agent'
INNER
  sudo rm -rf /tmp/ghostB
  sudo nohup bash "$HOME/tr/ghostB_dbg_run.sh" > /tmp/ghostB_agent.log 2>&1 &
  HB=""; for i in $(seq 1 45); do HB=$(PG "SELECT hostname FROM endpoints WHERE tenant_id='$TB' AND endpoint_id='$EB'"); [ -n "$HB" ] && sleep 3 && [ "$(PG "SELECT (now() - last_seen < interval '60 seconds')::text FROM endpoints WHERE tenant_id='$TB' AND endpoint_id='$EB'")" = "true" ] && break; sleep 2; done
  check "tenant B debug agent is enrolled and reporting" true "$(PG "SELECT (now() - last_seen < interval '60 seconds')::text FROM endpoints WHERE tenant_id='$TB' AND endpoint_id='$EB'")"
  N0=0; for i in $(seq 1 20); do N0=$(CH "SELECT count() FROM ghost_events WHERE customer_id='$TB' AND machine_id='$EB' AND received_dt >= now() - INTERVAL 60 SECOND"); [ "${N0:-0}" -gt 0 ] 2>/dev/null && break; sleep 3; done
  [ "${N0:-0}" -gt 0 ] 2>/dev/null && { echo "PASS  tenant B telemetry is flowing before the fault ($N0 events in 60 s)"; rec "telemetry flows before the fault" pass "$N0"; } || { echo "FAIL  no tenant B telemetry before the fault"; rec "telemetry flows before the fault" fail ""; FAILS=$((FAILS+1)); tail -6 /tmp/ghostB_agent.log | cut -c1-200; return 1; }
  echo "== 3. GCRF with actions ON, watching ONLY tenant B's endpoint (silence 45 s, poll 15 s) =="
  mkdir -p /tmp/dr
  printf "services:\n  gcrf:\n    environment:\n      GCRF_ACTIONS_ENABLED: \"true\"\n      GCRF_POLL_S: \"15\"\n      GCRF_SILENCE_S: \"45\"\n      GCRF_RESOURCES: '[{\"kind\":\"endpoint\",\"tenant\":\"%s\",\"endpoint\":\"%s\",\"silence_s\":45}]'\n" "$TB" "$EB" > /tmp/dr/gcrfB.yml
  GCRF_RESTORE=1
  gcrf_recreate /tmp/dr/gcrfB.yml
  sleep 10
  L=$(docker logs --since 1m ghostit-gcrf 2>&1 | grep 'GCRF started' | tail -1 | cut -c1-200); echo "$L"
  has "GCRF runs with actions enabled and exactly one resource" "1 resource(s), ACTIONS ENABLED" "$L"
  echo "== 4. waiting for the fault, GCRF's detection and repair (up to 12 min) =="
  ROW=""
  for i in $(seq 1 48); do
    sleep 15
    ROW=$(PG "SELECT state||'|'||simulated FROM gcrf_recoveries WHERE resource='endpoint:$TB/$EB' AND started_at > '$T0' AND simulated = false ORDER BY started_at DESC LIMIT 1")
    echo "  $(date +%T) tenant B recovery: ${ROW:-none yet}"
    case "$ROW" in committed*|rolled*|isolated*|escalat*|failed*|aborted*) break;; esac
  done
  echo "-- recovery stages:"; PG "SELECT state, attempt, left(reason,100), left(stages::text,1200) FROM gcrf_recoveries WHERE resource='endpoint:$TB/$EB' AND started_at > '$T0' ORDER BY started_at" | cut -c1-1400
  echo "-- commands to tenant B:"; PG "SELECT kind, status FROM commands WHERE tenant_id='$TB' AND endpoint_id='$EB' AND created_at > '$T0' ORDER BY created_at"
  grep -q "FAULT INJECTION" /tmp/ghostB_agent.log && { echo "PASS  the fault was injected (collector detached by the agent's own injector)"; rec "a real collector fault was injected" pass ""; } || { echo "FAIL  no fault injected"; rec "a real collector fault was injected" fail ""; FAILS=$((FAILS+1)); }
  case "$ROW" in
    committed*) echo "PASS  GCRF COMMITTED the repair on tenant B's real agent"; rec "GCRF committed a verified repair of the detached collector" pass "$ROW" ;;
    *) echo "FAIL  recovery ended as: ${ROW:-nothing}"; rec "GCRF committed a verified repair of the detached collector" fail "$ROW"; FAILS=$((FAILS+1)) ;;
  esac
  check "a restart_collector command reached tenant B" 1 "$([ "$(PG "SELECT count(*) FROM commands WHERE tenant_id='$TB' AND endpoint_id='$EB' AND kind='restart_collector' AND created_at > '$T0'")" -ge 1 ] && echo 1 || echo 0)"
  sleep 25
  N1=$(CH "SELECT count() FROM ghost_events WHERE customer_id='$TB' AND machine_id='$EB' AND received_dt >= now() - INTERVAL 60 SECOND")
  [ "${N1:-0}" -gt 0 ] 2>/dev/null && { echo "PASS  tenant B telemetry flows again after the repair ($N1 events in 60 s)"; rec "telemetry flows again after the repair" pass "$N1"; } || { echo "FAIL  tenant B telemetry still silent"; rec "telemetry flows again after the repair" fail "${N1:-}"; FAILS=$((FAILS+1)); }
  echo "== tenant A must be untouched =="
  check "tenant A endpoint is active" active "$(PG "SELECT status FROM endpoints WHERE tenant_id='customer-test-001' AND endpoint_id='vm-test'")"
  check "tenant A agent is still reporting" true "$(PG "SELECT (now() - last_seen < interval '120 seconds')::text FROM endpoints WHERE tenant_id='customer-test-001' AND endpoint_id='vm-test'")"
  check "tenant A received no command (log unchanged)" "$A_LOG0" "$(sudo cat /var/lib/ghostit/agent-control-state/executed.log 2>/dev/null | wc -l)"
  check "no command was created for tenant A during the run" 0 "$(PG "SELECT count(*) FROM commands WHERE tenant_id='customer-test-001' AND created_at > '$T0'")"
  sudo nft list table inet ghost_isolation >/dev/null 2>&1 && { echo "FAIL  the HOST has an isolation table"; rec "host has no isolation table" fail ""; FAILS=$((FAILS+1)); } || { echo "PASS  the host has no isolation table"; rec "host has no isolation table" pass ""; }
  echo
  if [ "$FAILS" = 0 ]; then echo "ALL PASS (collector failure healed on a real agent)"; else echo "$FAILS check(s) FAILED"; fi
  return $FAILS
}
main; rc=$?; echo "exit code: $rc"
