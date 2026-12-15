#!/usr/bin/env bash
# Acceptance, live part D (roadmap section 3, step 17): a SECOND TENANT on a REAL agent; the first tenant is unaffected.
# Needs: command keys unsealed (bash ~/tr/gcrf_up.sh), sudo, the production agent service running, ~/agent_cmd_e2e.sh and ~/tr/p4d_live.py (VM-only helpers).
# Stops ghostit-gcrf for the run and starts it again. Writes ~/tr/acceptance_live_second_tenant.json. Exit code = number of failed checks.
GCRF_WAS_RUNNING=0; FAILS=0; RES=(); IID_B=""; T_START=$(date +%s); BIP=172.18.250.2; TB=customer-test-002; EB=vm-test-b
rec() { RES+=("$1|$2|$3"); }
check() { if [ "$2" = "$3" ]; then echo "PASS  $1 ($3)"; rec "$1" pass "$3"; else echo "FAIL  $1 (expected $2, got $3)"; rec "$1" fail "expected $2 got $3"; FAILS=$((FAILS+1)); fi; }
has() { if echo "$3" | grep -q "$2"; then echo "PASS  $1"; rec "$1" pass ""; else echo "FAIL  $1"; rec "$1" fail "pattern not found"; FAILS=$((FAILS+1)); fi; }
PG() { docker exec ghostlayer-ghostit-postgres-1 psql -U ghostit -d ghostit -At -c "$1" </dev/null; }
gc() { docker run --rm --network ghostit-network --user "$(id -u):$(id -g)" -e GHOST_PG_HOST=postgres -e GHOST_PG_PASSWORD -e GHOST_CH_HOST=clickhouse -e GHOST_CH_PASSWORD -e GCRF_COMMAND_SIGNER \
  -e GCRF_COMMAND_KEY_FILE=/run/gcrf/command.key -e GCRF_COMMAND_MLDSA_KEY_FILE=/run/gcrf/command.key.mldsa \
  -v "$KD/command2.key:/run/gcrf/command.key:ro" -v "$KD/command2.key.mldsa:/run/gcrf/command.key.mldsa:ro" -v "$HOME/tr/p4d_live_b.py:/tmp/live.py:ro" \
  ghostlayer-ghostit-gcrf:p86 "$@" </dev/null 2>&1 | grep -v 'unknown PostgreSQL timezone'; }
probe_b() { docker run --rm --network ghostit-network --entrypoint python ghostlayer-ghostit-detection:latest -c "import socket,sys; s=socket.socket(); s.settimeout(4); s.connect((sys.argv[1],18080))" "$BIP" </dev/null >/dev/null 2>&1 && echo reach || echo blocked; }
probe_a() { docker run --rm --network bridge --entrypoint python ghostlayer-ghostit-detection:latest -c "import socket,sys; s=socket.socket(); s.settimeout(4); s.connect((sys.argv[1],18080))" "$DGW" </dev/null >/dev/null 2>&1 && echo reach || echo blocked; }
report() {
  printf '%s\n' "${RES[@]}" | HEAD_SHA="$(cd ~/ghostlayer-ghostit && git rev-parse --short HEAD)" T_START="$T_START" python3 -c '
import json, os, sys, time
steps = []
for i, l in enumerate([x.rstrip("\n") for x in sys.stdin if x.strip()], 1):
    n, s, d = (l.split("|", 2) + ["", ""])[:3]
    steps.append({"n": i, "name": n, "status": s, "detail": d})
r = {"stage": "2-live-part-D-second-tenant-real-agent", "repo_head": os.environ["HEAD_SHA"], "seconds": int(time.time()) - int(os.environ["T_START"]),
     "summary": {k: sum(1 for s in steps if s["status"] == k) for k in ("pass", "fail")}, "steps": steps,
     "note": "second REAL agent (tenant customer-test-002, endpoint vm-test-b) in its own network namespace on the ghostit bridge; its eBPF probes see the whole host so host events are also stored under tenant B for the minutes it ran; the tenant B incident is a labelled live test row; production agent (tenant A) untouched"}
json.dump(r, open(os.path.expanduser("~/tr/acceptance_live_second_tenant.json"), "w"), indent=2)
print("report written: ~/tr/acceptance_live_second_tenant.json  pass=%d fail=%d" % (r["summary"]["pass"], r["summary"]["fail"]))'
}
teardown_ns() {
  sudo ip netns pids ghostB 2>/dev/null | xargs -r sudo kill 2>/dev/null; sleep 2
  sudo ip netns pids ghostB 2>/dev/null | xargs -r sudo kill -9 2>/dev/null
  sudo ip netns delete ghostB 2>/dev/null; sudo ip link del vethB0 2>/dev/null
  return 0
}
cleanup() {
  echo "== cleanup =="
  LP=$(cat /tmp/p2probe.pid 2>/dev/null); [ -n "$LP" ] && ps -o args= -p "$LP" 2>/dev/null | grep -q "^python3 -m http.server 18080" && kill "$LP" 2>/dev/null; rm -f /tmp/p2probe.pid
  teardown_ns && echo "second agent and namespace removed"
  [ -n "$IID_B" ] && PG "UPDATE incidents SET closed = true, updated_at = now() WHERE incident_id = '$IID_B'" | tail -1
  ( cd ~/ghostlayer-ghostit && $RUN python -m control.cli policy $TB ping,report_status,probe_collector --actor p152test 2>&1 | grep -v level=warning | tail -1 )
  echo "ghostit-agent service (tenant A) now: $(systemctl is-active ghostit-agent) (never touched in this run)"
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
  python3 - <<'PYEOF' || return 1
import os
s = open(os.path.expanduser("~/tr/p4d_live.py")).read()
old = 'T, E = "customer-test-001", "vm-test"'
assert s.count(old) == 1, "live.py anchor"
open(os.path.expanduser("~/tr/p4d_live_b.py"), "w").write(s.replace(old, 'T, E = "customer-test-002", "vm-test-b"'))
print("live helper for tenant B written")
PYEOF
  ALLOW=$(for n in ghostit-control ghostit-gateway; do docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' $n 2>/dev/null; done | tr ' ' '\n' | grep -E '^[0-9.]+$' | sort -u | paste -sd,)
  GWIP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' ghostit-gateway)
  CIP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' ghostit-control)
  DGW=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')
  BR=br-$(docker network inspect ghostit-network -f '{{.Id}}' | cut -c1-12)
  [ -n "$ALLOW" ] && [ -n "$GWIP" ] && [ -n "$CIP" ] && [ -n "$DGW" ] && ip link show "$BR" >/dev/null 2>&1 || { echo "ABORT: addresses or bridge not found"; return 1; }
  systemctl is-active --quiet ghostit-agent || { echo "ABORT: the production agent service is not active"; return 1; }
  trap cleanup EXIT
  teardown_ns
  docker inspect -f '{{.State.Running}}' ghostit-gcrf 2>/dev/null | grep -q true && GCRF_WAS_RUNNING=1
  [ "$GCRF_WAS_RUNNING" = 1 ] && docker stop ghostit-gcrf >/dev/null && echo "stopped ghostit-gcrf for the run"
  echo "== tenant A baseline (production agent, must not change) =="
  A_LOG0=$(sudo cat /var/lib/ghostit/agent-control-state/executed.log 2>/dev/null | wc -l)
  A_PROP0=$(PG "SELECT count(*) FROM isolation_proposals WHERE tenant_id='customer-test-001' AND status IN ('approved','executed')")
  echo "A executed-command log lines: $A_LOG0 | A approved/executed proposals: $A_PROP0"
  [ "$A_LOG0" -gt 0 ] || { echo "ABORT: could not read tenant A command log (empty or unreadable)"; return 1; }
  check "tenant A endpoint is active before the run" active "$(PG "SELECT status FROM endpoints WHERE tenant_id='customer-test-001' AND endpoint_id='vm-test'")"
  mkdir -p /tmp/p2probe && ( cd /tmp/p2probe && python3 -m http.server 18080 --bind 0.0.0.0 >/dev/null 2>&1 & echo $! > /tmp/p2probe.pid )
  LISTEN_PID=$(cat /tmp/p2probe.pid); sleep 1
  check "tenant A baseline: a container reaches the host" reach "$(probe_a)"
  echo "== tenant B certificate =="
  if [ ! -f "$PKI/agents/${TB}__${EB}.crt" ]; then sudo bash ~/ghostlayer-ghostit/scripts/pki.sh agent "$PKI" "$TB" "$EB" 7 2>&1 | tail -1 | cut -c1-160; fi
  sudo test -f "$PKI/agents/${TB}__${EB}.crt" && sudo test -f "$PKI/agents/${TB}__${EB}.key" && { echo "PASS  tenant B certificate and key exist"; rec "tenant B certificate issued by the same CA" pass ""; } || { echo "FAIL  no tenant B certificate"; rec "tenant B certificate issued by the same CA" fail ""; return 1; }
  $RUN python -m control.cli policy $TB ping,report_status,isolate_network,release_isolation --actor p152test 2>&1 | grep -v level=warning | tail -1
  echo "== tenant B network namespace on the ghostit bridge ($BR), address $BIP =="
  sudo ip netns add ghostB && sudo ip link add vethB0 type veth peer name vethB1 && sudo ip link set vethB0 master "$BR" && sudo ip link set vethB0 up \
    && sudo ip link set vethB1 netns ghostB && sudo ip netns exec ghostB ip addr add $BIP/16 dev vethB1 && sudo ip netns exec ghostB ip link set vethB1 up \
    && sudo ip netns exec ghostB ip link set lo up && sudo ip netns exec ghostB ip route add default via 172.18.0.1 || { echo "ABORT: namespace setup failed"; return 1; }
  cat > ~/tr/ghostB_run.sh <<INNER
set -a; . /etc/ghostit/agent.env; set +a
export GHOST_CUSTOMER_ID=$TB GHOST_GW_CA=$PKI/ca.crt GHOST_GW_CERT=$PKI/agents/${TB}__${EB}.crt GHOST_GW_KEY=$PKI/agents/${TB}__${EB}.key
export GHOST_GW_URL=https://$GWIP:9443 GHOST_GW_DOMAIN=localhost GHOST_CONTROL_URL=https://$CIP:9444 GHOST_CONTROL_DOMAIN=localhost
export GHOST_TRANSPORT=grpc GHOST_BPF_OBJ=/opt/ghostit/ghost_agent.bpf.o GHOST_OUTBOX_DIR=/tmp/ghostB/outbox GHOST_CONTROL_STATE_DIR=/tmp/ghostB/state
export GHOST_COMMAND_TRUST=$REPO/control/trust/command_trust.json GHOST_COMMAND_TRUST_ANCHOR=$REPO/control/trust/command_trust.anchor.json
export GHOST_ISOLATION_ALLOW=$ALLOW GHOST_IGNORE_CGROUPS_FILE=/etc/ghostit/ignored_cgroups.list RUST_LOG=info
mkdir -p /tmp/ghostB/outbox /tmp/ghostB/state
exec ip netns exec ghostB unshare --uts sh -c 'hostname ghost-b-vm; exec /opt/ghostit/ghost-agent'
INNER
  sudo rm -rf /tmp/ghostB
  sudo nohup bash "$HOME/tr/ghostB_run.sh" > /tmp/ghostB_agent.log 2>&1 &
  sleep 1
  sudo ip netns exec ghostB python3 -m http.server 18080 --bind 0.0.0.0 --directory /tmp/p2probe >/dev/null 2>&1 &
  echo "== waiting for the tenant B agent to check in (up to 90 s) =="
  HB=""; for i in $(seq 1 45); do HB=$(PG "SELECT hostname FROM endpoints WHERE tenant_id='$TB' AND endpoint_id='$EB'"); [ -n "$HB" ] && break; sleep 2; done
  if [ -z "$HB" ]; then echo "FAIL  tenant B endpoint never appeared"; rec "tenant B real agent checks in and is enrolled" fail ""; FAILS=$((FAILS+1)); tail -8 /tmp/ghostB_agent.log | cut -c1-220; return 1; fi
  echo "PASS  tenant B endpoint enrolled: hostname $HB"; rec "tenant B real agent checks in and is enrolled" pass "$HB"
  check "tenant B hostname differs from tenant A's host" 1 "$([ "$HB" != "$(PG "SELECT hostname FROM endpoints WHERE tenant_id='customer-test-001' AND endpoint_id='vm-test'")" ] && echo 1 || echo 0)"
  check "tenant B baseline: a container reaches the tenant B agent" reach "$(probe_b)"
  echo "== a critical test incident for tenant B =="
  IID_B=$(cat /proc/sys/kernel/random/uuid)
  gc python /tmp/live.py incident "$IID_B" | tail -1 | cut -c1-160
  out=$(gc python /tmp/live.py cycle "$BIP:18080"); echo "$out" | cut -c1-240
  PID=""; for i in 1 2 3 4 5; do PID=$(PG "SELECT proposal_id FROM isolation_proposals WHERE incident_id='$IID_B'"); [ -n "$PID" ] && break; sleep 2; out=$(gc python /tmp/live.py cycle "$BIP:18080"); done
  [ -n "$PID" ] || { echo "ABORT: no proposal for the tenant B incident"; rec "pending proposal for the tenant B incident" fail ""; FAILS=$((FAILS+1)); return 1; }
  check "proposal is pending, scoped to tenant B and endpoint B" "pending|$TB|$EB" "$(PG "SELECT status||'|'||tenant_id||'|'||endpoint_id FROM isolation_proposals WHERE proposal_id='$PID'")"
  sudo ip netns exec ghostB nft list table inet ghost_isolation >/dev/null 2>&1 && { echo "FAIL  tenant B isolated before approval"; rec "no isolation before approval" fail ""; FAILS=$((FAILS+1)); } || { echo "PASS  no isolation on tenant B before approval"; rec "no isolation before approval" pass ""; }
  out=$(gc python -m gcrf.cli isolation-approve "$PID" gcrf-incident-bridge "self approval"); echo "$out" | cut -c1-160
  has "self-approval is refused" "requester of an isolation cannot approve" "$out"
  out=$(gc python -m gcrf.cli isolation-approve "$PID" keerthi "second tenant test: approved by the operator"); echo "$out" | cut -c1-160
  has "approval accepted" "^approved" "$out"
  echo "== desk cycle: isolation of tenant B =="
  out=$(gc python /tmp/live.py cycle "$BIP:18080"); echo "$out" | cut -c1-240
  check "proposal executed" executed "$(PG "SELECT status FROM isolation_proposals WHERE proposal_id='$PID'")"
  check "tenant B endpoint is isolated" isolated "$(PG "SELECT status FROM endpoints WHERE tenant_id='$TB' AND endpoint_id='$EB'")"
  has "external witness: probe blocked" "external probe blocked now: True" "$out"
  sudo ip netns exec ghostB nft list table inet ghost_isolation >/dev/null 2>&1 && { echo "PASS  the isolation table exists inside the tenant B namespace"; rec "isolation table exists inside the tenant B namespace" pass ""; } || { echo "FAIL  no table in the tenant B namespace"; rec "isolation table exists inside the tenant B namespace" fail ""; FAILS=$((FAILS+1)); }
  check "a container is blocked from the tenant B agent while isolated" blocked "$(probe_b)"
  W=$(PG "SELECT string_agg(w->>'name', ',' ORDER BY w->>'name') FROM response_outcomes o, jsonb_array_elements(o.verification->'witnesses') w WHERE o.incident_id='$IID_B'")
  check "three witnesses recorded on the tenant B case" "isolation_command_result,isolation_external_probe,isolation_live_state" "$W"
  echo "== while tenant B is isolated, tenant A must be untouched =="
  sudo nft list table inet ghost_isolation >/dev/null 2>&1 && { echo "FAIL  the HOST has an isolation table"; rec "tenant A host has no isolation table" fail ""; FAILS=$((FAILS+1)); } || { echo "PASS  the host (tenant A) has no isolation table"; rec "tenant A host has no isolation table" pass ""; }
  check "tenant A endpoint is still active" active "$(PG "SELECT status FROM endpoints WHERE tenant_id='customer-test-001' AND endpoint_id='vm-test'")"
  check "tenant A agent is still reporting (seen in the last 120 s)" true "$(PG "SELECT (now() - last_seen < interval '120 seconds')::text FROM endpoints WHERE tenant_id='customer-test-001' AND endpoint_id='vm-test'")"
  check "tenant A still reachable from a container" reach "$(probe_a)"
  check "tenant A received no command (its executed-command log is unchanged)" "$A_LOG0" "$(sudo cat /var/lib/ghostit/agent-control-state/executed.log 2>/dev/null | wc -l)"
  check "tenant A has no new approved or executed proposal" "$A_PROP0" "$(PG "SELECT count(*) FROM isolation_proposals WHERE tenant_id='customer-test-001' AND status IN ('approved','executed')")"
  [ "$(sudo cat /tmp/ghostB/state/executed.log 2>/dev/null | wc -l)" -ge 1 ] && { echo "PASS  tenant B's own agent log holds the executed command"; rec "tenant B agent executed the command (its own log)" pass ""; } || { echo "FAIL  tenant B agent log empty"; rec "tenant B agent executed the command (its own log)" fail ""; FAILS=$((FAILS+1)); }
  echo "== release =="
  gc python -m gcrf.cli release-isolation $TB $EB | tail -1 | cut -c1-200
  sudo ip netns exec ghostB nft list table inet ghost_isolation >/dev/null 2>&1 && { echo "FAIL  table still present"; rec "table removed after release" fail ""; FAILS=$((FAILS+1)); } || { echo "PASS  table removed after release"; rec "table removed after release" pass ""; }
  check "a container reaches the tenant B agent again" reach "$(probe_b)"
  check "tenant B case is closed as released" released "$(PG "SELECT outcome FROM response_outcomes WHERE incident_id='$IID_B'")"
  check "tenant B endpoint is active again" active "$(PG "SELECT status FROM endpoints WHERE tenant_id='$TB' AND endpoint_id='$EB'")"
  check "tenant A endpoint is still active after the release" active "$(PG "SELECT status FROM endpoints WHERE tenant_id='customer-test-001' AND endpoint_id='vm-test'")"
  echo
  if [ "$FAILS" = 0 ]; then echo "ALL PASS (second tenant on a real agent)"; else echo "$FAILS check(s) FAILED"; fi
  return $FAILS
}
main; rc=$?; echo "exit code: $rc"
