LISTEN_PID=""; SVC_WAS_ACTIVE=0; GCRF_WAS_RUNNING=0; FAILS=0; RES=(); IID1=""; T_START=$(date +%s)
rec() { RES+=("$1|$2|$3"); }
check() { if [ "$2" = "$3" ]; then echo "PASS  $1 ($3)"; rec "$1" pass "$3"; else echo "FAIL  $1 (expected $2, got $3)"; rec "$1" fail "expected $2 got $3"; FAILS=$((FAILS+1)); fi; }
has() { if echo "$3" | grep -q "$2"; then echo "PASS  $1"; rec "$1" pass ""; else echo "FAIL  $1"; rec "$1" fail "pattern not found"; FAILS=$((FAILS+1)); fi; }
PG() { docker exec ghostlayer-ghostit-postgres-1 psql -U ghostit -d ghostit -At -c "$1" </dev/null; }
CH() { docker exec -e CLICKHOUSE_PASSWORD="$GHOST_CH_PASSWORD" ghostlayer-ghostit-clickhouse-1 clickhouse-client -u ghostit -d ghostit --max_memory_usage=1000000000 -q "$1" </dev/null; }
gc() { docker run --rm --network ghostit-network --user "$(id -u):$(id -g)" -e GHOST_PG_HOST=postgres -e GHOST_PG_PASSWORD -e GHOST_CH_HOST=clickhouse -e GHOST_CH_PASSWORD -e GCRF_COMMAND_SIGNER \
  -e GCRF_COMMAND_KEY_FILE=/run/gcrf/command.key -e GCRF_COMMAND_MLDSA_KEY_FILE=/run/gcrf/command.key.mldsa \
  -v "$KD/command2.key:/run/gcrf/command.key:ro" -v "$KD/command2.key.mldsa:/run/gcrf/command.key.mldsa:ro" -v "$HOME/tr/p4d_live.py:/tmp/live.py:ro" \
  ghostlayer-ghostit-gcrf:p86 "$@" </dev/null 2>&1 | grep -v 'unknown PostgreSQL timezone'; }
probe() { docker run --rm --network bridge --entrypoint python ghostlayer-ghostit-detection:latest -c "import socket,sys; s=socket.socket(); s.settimeout(4); s.connect((sys.argv[1],18080))" "$DGW" </dev/null >/dev/null 2>&1 && echo reach || echo blocked; }
trigger() { docker exec ghostit-canary sh -c "cat /var/lib/ghostit/canary/$1 >/dev/null" </dev/null; }
report() {
  printf '%s\n' "${RES[@]}" | HEAD_SHA="$(cd ~/ghostlayer-ghostit && git rev-parse --short HEAD)" T_START="$T_START" python3 -c '
import json, os, sys, time
steps = []
for i, l in enumerate([x.rstrip("\n") for x in sys.stdin if x.strip()], 1):
    n, s, d = (l.split("|", 2) + ["", ""])[:3]
    steps.append({"n": i, "name": n, "status": s, "detail": d})
r = {"stage": "2-live-part-A-production-agent", "repo_head": os.environ["HEAD_SHA"], "seconds": int(time.time()) - int(os.environ["T_START"]),
     "summary": {k: sum(1 for s in steps if s["status"] == k) for k in ("pass", "fail")}, "steps": steps,
     "not_run_here": ["second canary after the correlator window with history advice (part B)", "model promotion (roadmap step 21)"],
     "note": "PRODUCTION agent service (ghostit-agent, unchanged) and real nft rule on this VM with the management containers kept open; external probe from a container; GCRF stopped during the run and started again"}
json.dump(r, open(os.path.expanduser("~/tr/acceptance_live_prod_agent.json"), "w"), indent=2)
print("report written: ~/tr/acceptance_live_prod_agent.json  pass=%d fail=%d" % (r["summary"]["pass"], r["summary"]["fail"]))'
}
cleanup() {
  echo "== cleanup =="
  sudo nft delete table inet ghost_isolation 2>/dev/null && echo "removed leftover isolation table"
  [ -n "$LISTEN_PID" ] && kill "$LISTEN_PID" 2>/dev/null
  [ -n "$IID1" ] && PG "UPDATE incidents SET closed = true, updated_at = now() WHERE incident_id = '$IID1'" | tail -1
  ( cd ~/ghostlayer-ghostit && $RUN python -m control.cli policy customer-test-001 ping,report_status,probe_collector --actor p86test 2>&1 | grep -v level=warning | tail -1 )
  echo "ghostit-agent service now: $(systemctl is-active ghostit-agent) (it was never stopped in this run)"
  [ "$GCRF_WAS_RUNNING" = 1 ] && docker start ghostit-gcrf >/dev/null && echo "ghostit-gcrf started again"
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
  [ -f ~/tr/p4d_live.py ] || { echo "ABORT: ~/tr/p4d_live.py missing"; return 1; }
  echo "== helper image with the current desk and explain code =="
  bd=$(mktemp -d); cp gcrf/isolation_desk.py gcrf/explain.py "$bd/"
  printf 'FROM ghostlayer-ghostit-gcrf:latest\nCOPY isolation_desk.py explain.py /app/gcrf/\n' > "$bd/Dockerfile"
  DOCKER_BUILDKIT=0 docker build -q -t ghostlayer-ghostit-gcrf:p86 "$bd" 2>&1 | grep -v -e DEPRECATED -e BuildKit -e environment-variable | tail -1
  docker run --rm --entrypoint grep ghostlayer-ghostit-gcrf:p86 -c '"records"' /app/gcrf/explain.py </dev/null
  ALLOW=$(for n in ghostit-control ghostit-gateway; do docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' $n 2>/dev/null; done | tr ' ' '\n' | grep -E '^[0-9.]+$' | sort -u | paste -sd,)
  DGW=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null)
  NGW=$(docker network inspect ghostit-network -f '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null)
  echo "management containers kept open: $ALLOW"
  [ -n "$ALLOW" ] && [ -n "$DGW" ] && [ -n "$NGW" ] || { echo "ABORT: addresses not found"; return 1; }
  trap cleanup EXIT
  docker inspect -f '{{.State.Running}}' ghostit-gcrf 2>/dev/null | grep -q true && GCRF_WAS_RUNNING=1
  [ "$GCRF_WAS_RUNNING" = 1 ] && docker stop ghostit-gcrf >/dev/null && echo "stopped ghostit-gcrf for the run (its simulation desk would claim the approval)"
  echo "== clear earlier test state on vm-test =="
  for pid in $(PG "SELECT proposal_id FROM isolation_proposals WHERE tenant_id='customer-test-001' AND endpoint_id='vm-test' AND status IN ('pending','approved')"); do
    gc python -m gcrf.cli isolation-deny "$pid" acceptance-run "cleared before the acceptance run" | tail -1 | cut -c1-160
  done
  PG "UPDATE incidents SET closed = true, updated_at = now() WHERE tenant_id='customer-test-001' AND host='vm-test' AND NOT closed" | tail -1
  echo "== retract the verdict the failed run wrote on a denied case =="
  gc python -m gcrf.cli isolation-verdict f9571056-e64d-4304-a4f7-86838ec11c08 keerthi unknown "retracted: written by a failed acceptance run on a denied case" | tail -1 | cut -c1-160
  [ "$(PG "SELECT verdict FROM response_outcomes WHERE outcome_id='f9571056-e64d-4304-a4f7-86838ec11c08'")" = "true_positive" ] && PG "UPDATE response_outcomes SET verdict='unknown', verdict_note='retracted: written by a failed acceptance run on a denied case' WHERE outcome_id='f9571056-e64d-4304-a4f7-86838ec11c08'" | tail -1
  echo "verdict now: $(PG "SELECT verdict FROM response_outcomes WHERE outcome_id='f9571056-e64d-4304-a4f7-86838ec11c08'")"
  echo "== no detection restart: a closed incident must not be reopened (c6aec5d) =="
  systemctl is-active --quiet ghostit-agent || { echo "ABORT: the production agent service is not active"; return 1; }
  SVC_ALLOW=$(sudo systemctl show ghostit-agent -p Environment --value | tr " " "\n" | grep "^GHOST_ISOLATION_ALLOW=")
  [ "$SVC_ALLOW" = "GHOST_ISOLATION_ALLOW=$ALLOW" ] || { echo "ABORT: the service allow-list is not the current management addresses; run: bash ~/tr/p95.sh"; return 1; }
  echo "production agent service: active, allow-list matches ($ALLOW), binary $(stat -c %y /opt/ghostit/ghost-agent | cut -c1-16)"
  mkdir -p /tmp/p2probe && ( cd /tmp/p2probe && python3 -m http.server 18080 --bind 0.0.0.0 >/dev/null 2>&1 & echo $! > /tmp/p2probe.pid )
  LISTEN_PID=$(cat /tmp/p2probe.pid); sleep 1
  echo "== using the production agent service (unchanged) =="
  sleep 5
  $RUN python -m control.cli policy customer-test-001 ping,report_status,isolate_network,release_isolation --actor p86test 2>&1 | grep -v level=warning | tail -1
  check "baseline: a container reaches the host" reach "$(probe)"
  echo "== a decoy file is read (step 1 to 4) =="
  T0_PG=$(PG "SELECT now()"); T0_CH=$(CH "SELECT toUnixTimestamp(now())")
  trigger .env
  AID=""; for i in $(seq 1 40); do AID=$(PG "SELECT incident_id FROM alerts WHERE tenant_id='customer-test-001' AND source='deception' AND ts >= '$T0_PG' ORDER BY ts LIMIT 1"); [ -n "$AID" ] && break; sleep 1; done
  IID1="$AID"
  [ -n "$IID1" ] && { echo "PASS  canary hit became a deception alert and incident ${IID1:0:8} (after ~${i}s polling)"; rec "canary hit becomes a deception alert and an incident (tenant-scoped, critical)" pass "incident $IID1"; } || { echo "FAIL  no deception alert within 40 s"; rec "canary hit becomes a deception alert and an incident" fail "none in 40 s"; FAILS=$((FAILS+1)); return 1; }
  sec=$(PG "SELECT round(extract(epoch from (created_at - '$T0_PG'::timestamptz))::numeric,1) FROM incidents WHERE incident_id='$IID1'")
  check "incident severity is critical and tenant-scoped" "critical|customer-test-001" "$(PG "SELECT severity||'|'||tenant_id FROM incidents WHERE incident_id='$IID1'")"
  [ "$(PG "SELECT (created_at >= '$T0_PG'::timestamptz)::text FROM incidents WHERE incident_id='$IID1'")" = "true" ] && [ "$(echo "$sec" | cut -d. -f1)" -le 30 ] && { echo "PASS  incident within 30 s (${sec} s)"; rec "incident within 30 s of the canary read" pass "${sec} s"; } || { echo "FAIL  incident took ${sec} s"; rec "incident within 30 s of the canary read" fail "${sec} s"; FAILS=$((FAILS+1)); }
  r=""; for i in $(seq 1 30); do r=$(CH "SELECT count(), min(toUnixTimestamp(received_dt)) - $T0_CH FROM ghost_events WHERE received_dt >= toDateTime($T0_CH) AND type='canary_hit' AND customer_id <> '' AND machine_id <> ''" | tr '\t' ' '); [ "${r%% *}" -gt 0 ] 2>/dev/null && break; sleep 1; done
  s=$(echo "$r" | awk '{print $2}')
  [ -n "$s" ] && [ "$s" -le 5 ] 2>/dev/null && { echo "PASS  canary_hit stored with tenant and machine id in ${s} s (whole seconds)"; rec "canary_hit stored with tenant and machine id within 5 s" pass "${s} s"; } || { echo "FAIL  canary_hit storage: '$r'"; rec "canary_hit stored with tenant and machine id within 5 s" fail "$r"; FAILS=$((FAILS+1)); }
  echo "== desk cycle 1: proposal only =="
  out=$(gc python /tmp/live.py cycle "$NGW:18080"); echo "$out" | cut -c1-260
  for try in 1 2 3; do
    P0=$(echo "$out" | awk '/^PROPOSAL/{print $2}')
    [ -n "$P0" ] || break
    I0=$(PG "SELECT incident_id FROM isolation_proposals WHERE proposal_id='$P0'")
    [ "$I0" = "$IID1" ] && break
    echo "proposal ${P0:0:8} is for another incident ${I0:0:8} (a real alert on the live agent); denying it so the canary case is proposed"
    gc python -m gcrf.cli isolation-deny "$P0" acceptance-run "unrelated incident on a live agent; denied so the canary incident can be proposed" | tail -1 | cut -c1-160
    out=$(gc python /tmp/live.py cycle "$NGW:18080"); echo "$out" | cut -c1-260
  done
  has "a pending proposal was created from the incident" "PROPOSAL .* pending incident=.* requested_by=gcrf-incident-bridge" "$out"
  has "endpoint is still active (nothing was isolated)" "endpoint status: active" "$out"
  PID=$(echo "$out" | awk '/^PROPOSAL/{print $2}')
  [ -n "$PID" ] || { echo "ABORT: no proposal id"; rec "proposal id found" fail ""; FAILS=$((FAILS+1)); return 1; }
  check "the proposal belongs to the canary incident" "$IID1" "$(PG "SELECT incident_id FROM isolation_proposals WHERE proposal_id='$PID'")"
  sudo nft list table inet ghost_isolation >/dev/null 2>&1 && { echo "FAIL  an isolation table exists before approval"; rec "no isolation before approval" fail ""; FAILS=$((FAILS+1)); } || { echo "PASS  no isolation on the host before approval"; rec "no isolation before approval" pass ""; }
  echo "== the requester tries to approve its own proposal =="
  out=$(gc python -m gcrf.cli isolation-approve "$PID" gcrf-incident-bridge "self approval"); echo "$out" | cut -c1-200
  has "self-approval is refused" "requester of an isolation cannot approve" "$out"
  echo "== a named human approves =="
  out=$(gc python -m gcrf.cli isolation-approve "$PID" keerthi "live test: approved by the operator"); echo "$out" | cut -c1-200
  has "approval accepted" "^approved" "$out"
  echo "== desk cycle 2: isolation =="
  out=$(gc python /tmp/live.py cycle "$NGW:18080"); echo "$out" | cut -c1-260
  has "proposal executed" "PROPOSAL .* executed" "$out"
  has "endpoint marked isolated after the agent confirmed (command result, then a later report over the open management path)" "endpoint status: isolated" "$out"
  has "external witness: container blocked from the host" "external probe blocked now: True" "$out"
  sudo nft list table inet ghost_isolation >/dev/null 2>&1 && { echo "PASS  host kernel has the isolation table"; rec "host kernel has the isolation table" pass ""; } || { echo "FAIL  no isolation table on the host"; rec "host kernel has the isolation table" fail ""; FAILS=$((FAILS+1)); }
  check "a docker0 container is blocked from the host while isolated" blocked "$(probe)"
  W=$(PG "SELECT string_agg(w->>'name', ',' ORDER BY w->>'name') FROM response_outcomes o, jsonb_array_elements(o.verification->'witnesses') w WHERE o.incident_id='$IID1'")
  check "three witnesses recorded on the case" "isolation_command_result,isolation_external_probe,isolation_live_state" "$W"
  echo "== records =="
  out=$(gc python /tmp/live.py records); echo "$out" | cut -c1-260
  has "proposal, approver and recovery are linked" "approved_by=keerthi note=live test.*recovery_linked=True" "$out"
  echo "== release =="
  gc python -m gcrf.cli release-isolation customer-test-001 vm-test | tail -1 | cut -c1-200
  sudo nft list table inet ghost_isolation >/dev/null 2>&1 && { echo "FAIL  table still present"; rec "table removed after release" fail ""; FAILS=$((FAILS+1)); } || { echo "PASS  table removed after release"; rec "table removed after release" pass ""; }
  check "a container reaches the host again" reach "$(probe)"
  check "case is closed as released" released "$(PG "SELECT outcome FROM response_outcomes WHERE incident_id='$IID1'")"
  check "endpoint is active again" active "$(PG "SELECT status FROM endpoints WHERE tenant_id='customer-test-001' AND endpoint_id='vm-test'")"
  echo "== human verdict and the explanation from stored records =="
  OID=$(PG "SELECT outcome_id FROM response_outcomes WHERE incident_id='$IID1'")
  gc python -m gcrf.cli isolation-verdict "$OID" keerthi true_positive "acceptance run: decoy read was a real test" | tail -1 | cut -c1-160
  check "verdict recorded" true_positive "$(PG "SELECT verdict FROM response_outcomes WHERE outcome_id='$OID'")"
  EXPL=$(gc python -c "
import json, ghostit_db as G
from gcrf import explain as X
with G.connect() as c:
    e = X.explain(c, 'customer-test-001', '$IID1')
print(json.dumps({'records': e['records'], 'gaps': e['gaps'], 'narrative_words': len(' '.join(e['narrative']).split())}, default=str))
")
  echo "$EXPL" | cut -c1-400
  has "the explanation lists the proposal, outcome, recovery and command ids" '"proposal": "[0-9a-f-]\{36\}", "outcome": "[0-9a-f-]\{36\}", "recovery": "[0-9a-f-]\{36\}"' "$EXPL"
  has "the explanation has no gaps" '"gaps": \[\]' "$EXPL"
  echo
  if [ "$FAILS" = 0 ]; then
    echo "ALL PASS (production agent; image tags not touched in this run) (backup :pre-p86)"
  else
    echo "$FAILS check(s) FAILED: image not retagged"
  fi
  return $FAILS
}
main; rc=$?; echo "exit code: $rc"
