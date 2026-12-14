main() {
  cd ~/ghostlayer-ghostit || return 1
  set -a; . ./.env; set +a
  [ -f ~/tr/p100_prod.sh ] || { echo "ABORT: ~/tr/p100_prod.sh missing"; return 1; }
  eval "$(sed -n '1,/^trigger()/p' ~/tr/p100_prod.sh)"
  eval "$(sed -n '/^report()/,/^}/p' ~/tr/p100_prod.sh | sed -E 's/acceptance_live_prod_agent\.json/acceptance_live_ui_decision.json/g; s/2-live-part-A-production-agent/2-live-ui-decision/')"
  KEEP_PID=""
  cleanup() {
    echo "== cleanup =="
    [ -n "$KEEP_PID" ] && kill "$KEEP_PID" 2>/dev/null
    sudo -n nft delete table inet ghost_isolation 2>/dev/null && echo "removed leftover isolation table"
    [ -n "$LISTEN_PID" ] && kill "$LISTEN_PID" 2>/dev/null
    [ -n "$IID1" ] && PG "UPDATE incidents SET closed = true, updated_at = now() WHERE incident_id = '$IID1'" | tail -1
    ( cd ~/ghostlayer-ghostit && $RUN python -m control.cli policy customer-test-001 ping,report_status,probe_collector --actor p108test 2>&1 | grep -v level=warning | tail -1 )
    [ "$GCRF_WAS_RUNNING" = 1 ] && docker start ghostit-gcrf >/dev/null && echo "ghostit-gcrf started again"
    echo "ghostit-agent service now: $(systemctl is-active ghostit-agent)"
    report
    echo "cleanup done"
  }
  eval "$(grep -E '^(REPO|PKI|BPF|C|RUN|K)=' ~/agent_cmd_e2e.sh)"
  sudo -v || return 1
  ( while true; do sudo -n true; sleep 50; done ) >/dev/null 2>&1 & KEEP_PID=$!
  KD=/run/user/$(id -u)/ghostit
  [ -s "$KD/command2.key" ] && [ -s "$KD/command2.key.mldsa" ] || { echo "ABORT: command key not unsealed. Run: bash ~/tr/gcrf_up.sh"; kill $KEEP_PID; return 1; }
  [ -f ~/tr/p4d_live.py ] || { echo "ABORT: ~/tr/p4d_live.py missing"; kill $KEEP_PID; return 1; }
  docker image inspect ghostlayer-ghostit-gcrf:p86 >/dev/null 2>&1 || { echo "ABORT: image gcrf:p86 missing"; kill $KEEP_PID; return 1; }
  ALLOW=$(for n in ghostit-control ghostit-gateway; do docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' $n 2>/dev/null; done | tr ' ' '\n' | grep -E '^[0-9.]+$' | sort -u | paste -sd,)
  DGW=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null)
  NGW=$(docker network inspect ghostit-network -f '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null)
  [ -n "$ALLOW" ] && [ -n "$DGW" ] && [ -n "$NGW" ] || { echo "ABORT: addresses not found"; kill $KEEP_PID; return 1; }
  systemctl is-active --quiet ghostit-agent || { echo "ABORT: agent service not active"; kill $KEEP_PID; return 1; }
  [ "$(sudo systemctl show ghostit-agent -p Environment --value | tr ' ' '\n' | grep '^GHOST_ISOLATION_ALLOW=')" = "GHOST_ISOLATION_ALLOW=$ALLOW" ] || { echo "ABORT: allow-list differs; run bash ~/tr/p95.sh"; kill $KEEP_PID; return 1; }
  echo "production agent: active, binary $(stat -c %y /opt/ghostit/ghost-agent | cut -c1-16), management open: $ALLOW"
  trap cleanup EXIT
  docker inspect -f '{{.State.Running}}' ghostit-gcrf 2>/dev/null | grep -q true && GCRF_WAS_RUNNING=1
  [ "$GCRF_WAS_RUNNING" = 1 ] && docker stop ghostit-gcrf >/dev/null && echo "stopped ghostit-gcrf for the run"
  echo "== clear earlier test state on vm-test"
  for pid in $(PG "SELECT proposal_id FROM isolation_proposals WHERE tenant_id='customer-test-001' AND endpoint_id='vm-test' AND status IN ('pending','approved')"); do
    gc python -m gcrf.cli isolation-deny "$pid" acceptance-run "cleared before the screen test" | tail -1 | cut -c1-120
  done
  PG "UPDATE incidents SET closed = true, updated_at = now() WHERE tenant_id='customer-test-001' AND host='vm-test' AND NOT closed" | tail -1
  mkdir -p /tmp/p2probe && ( cd /tmp/p2probe && python3 -m http.server 18080 --bind 0.0.0.0 >/dev/null 2>&1 & echo $! > /tmp/p2probe.pid )
  LISTEN_PID=$(cat /tmp/p2probe.pid); sleep 1
  $RUN python -m control.cli policy customer-test-001 ping,report_status,isolate_network,release_isolation --actor p108test 2>&1 | grep -v level=warning | tail -1
  check "baseline: a container reaches the host" reach "$(probe)"
  echo "== a decoy file is read"
  T0_PG=$(PG "SELECT now()")
  trigger .env
  AID=""; for i in $(seq 1 40); do AID=$(PG "SELECT incident_id FROM alerts WHERE tenant_id='customer-test-001' AND source='deception' AND ts >= '$T0_PG' ORDER BY ts LIMIT 1"); [ -n "$AID" ] && break; sleep 1; done
  IID1="$AID"
  [ -n "$IID1" ] && { echo "PASS  decoy read became incident ${IID1:0:8}"; rec "decoy read becomes an incident without a detection restart" pass "incident $IID1"; } || { echo "FAIL  no incident"; rec "decoy read becomes an incident" fail ""; FAILS=$((FAILS+1)); return 1; }
  echo "== desk cycle 1: proposal only"
  out=$(gc python /tmp/live.py cycle "$NGW:18080"); echo "$out" | cut -c1-200
  for try in 1 2 3; do
    P0=$(echo "$out" | awk '/^PROPOSAL/{print $2}'); [ -n "$P0" ] || break
    I0=$(PG "SELECT incident_id FROM isolation_proposals WHERE proposal_id='$P0'"); [ "$I0" = "$IID1" ] && break
    echo "proposal ${P0:0:8} is for another incident ${I0:0:8}; denying it so the canary case is proposed"
    gc python -m gcrf.cli isolation-deny "$P0" acceptance-run "unrelated incident on a live agent; denied so the canary incident can be proposed" | tail -1 | cut -c1-120
    out=$(gc python /tmp/live.py cycle "$NGW:18080"); echo "$out" | cut -c1-200
  done
  PID=$(echo "$out" | awk '/^PROPOSAL/{print $2}')
  [ -n "$PID" ] || { echo "ABORT: no proposal"; rec "proposal exists" fail ""; FAILS=$((FAILS+1)); return 1; }
  check "the pending proposal belongs to the canary incident" "$IID1" "$(PG "SELECT incident_id FROM isolation_proposals WHERE proposal_id='$PID'")"
  echo
  echo ">>> YOUR TURN: open http://localhost:8001/command/ in the browser, log in, open the Response screen."
  echo ">>> Find the proposal for vm-test (incident ${IID1:0:8}), type a short note, press 'Approve isolation'."
  echo ">>> Waiting up to 5 minutes. Nothing is isolated until you approve."
  st=""; for i in $(seq 1 100); do st=$(PG "SELECT status||'|'||coalesce(decided_by,'') FROM isolation_proposals WHERE proposal_id='$PID'"); case "$st" in pending*) sleep 3;; *) break;; esac; done
  echo "proposal now: $st"
  check "the proposal was approved through the screen" approved "${st%%|*}"
  who="${st#*|}"
  { [ -n "$who" ] && [ "$who" != gcrf-incident-bridge ]; } && { echo "PASS  approved by a named person: $who"; rec "approved by a named person other than the requester" pass "$who"; } || { echo "FAIL  no named approver"; rec "approved by a named person other than the requester" fail "$who"; FAILS=$((FAILS+1)); }
  echo "note recorded with the decision: $(PG "SELECT left(coalesce(decision_note,''),80) FROM isolation_proposals WHERE proposal_id='$PID'")"
  [ "${st%%|*}" = approved ] || { echo "not approved in time; stopping (nothing was isolated)"; return 1; }
  echo "== desk cycle 2: isolation"
  out=$(gc python /tmp/live.py cycle "$NGW:18080"); echo "$out" | cut -c1-200
  has "proposal executed" "PROPOSAL .* executed" "$out"
  has "endpoint marked isolated after the agent confirmed" "endpoint status: isolated" "$out"
  has "external witness: container blocked from the host" "external probe blocked now: True" "$out"
  sudo -n nft list table inet ghost_isolation >/dev/null 2>&1 && { echo "PASS  host kernel has the isolation table"; rec "host kernel has the isolation table" pass ""; } || { echo "FAIL  no isolation table"; rec "host kernel has the isolation table" fail ""; FAILS=$((FAILS+1)); }
  check "a docker0 container is blocked from the host while isolated" blocked "$(probe)"
  W=$(PG "SELECT string_agg(w->>'name', ',' ORDER BY w->>'name') FROM response_outcomes o, jsonb_array_elements(o.verification->'witnesses') w WHERE o.incident_id='$IID1'")
  check "three witnesses recorded on the case" "isolation_command_result,isolation_external_probe,isolation_live_state" "$W"
  echo "== release (command line)"
  gc python -m gcrf.cli release-isolation customer-test-001 vm-test | tail -1 | cut -c1-160
  sudo -n nft list table inet ghost_isolation >/dev/null 2>&1 && { echo "FAIL  table still present"; rec "table removed after release" fail ""; FAILS=$((FAILS+1)); } || { echo "PASS  table removed after release"; rec "table removed after release" pass ""; }
  check "a container reaches the host again" reach "$(probe)"
  check "case is closed as released" released "$(PG "SELECT outcome FROM response_outcomes WHERE incident_id='$IID1'")"
  check "endpoint is active again" active "$(PG "SELECT status FROM endpoints WHERE tenant_id='customer-test-001' AND endpoint_id='vm-test'")"
  OID=$(PG "SELECT outcome_id FROM response_outcomes WHERE incident_id='$IID1'")
  echo
  echo ">>> YOUR TURN AGAIN: in the Response screen, under 'Decided and finished', find the vm-test case"
  echo ">>> and click 'Real attack'. Waiting up to 3 minutes (skipped if you do nothing)."
  v=""; for i in $(seq 1 60); do v=$(PG "SELECT coalesce(verdict,'') FROM response_outcomes WHERE outcome_id='$OID'"); case "$v" in true_positive|false_positive) break;; esac; sleep 3; done
  case "$v" in
    true_positive|false_positive) echo "PASS  verdict recorded through the screen: $v by $(PG "SELECT verdict_by FROM response_outcomes WHERE outcome_id='$OID'")"; rec "verdict recorded through the screen" pass "$v" ;;
    *) echo "NOT RUN  no verdict was clicked in time"; rec "verdict recorded through the screen" not_run "" ;;
  esac
  echo
  [ "$FAILS" = 0 ] && echo "ALL CHECKS PASSED" || echo "$FAILS check(s) FAILED"
  return $FAILS
}
main; rc=$?; echo "exit code: $rc"
