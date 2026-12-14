FAILS=0; RES=(); IID2=""; T_START=$(date +%s)
rec() { RES+=("$1|$2|$3"); }
check() { if [ "$2" = "$3" ]; then echo "PASS  $1 ($3)"; rec "$1" pass "$3"; else echo "FAIL  $1 (expected $2, got $3)"; rec "$1" fail "expected $2 got $3"; FAILS=$((FAILS+1)); fi; }
has() { if echo "$3" | grep -q "$2"; then echo "PASS  $1"; rec "$1" pass ""; else echo "FAIL  $1"; rec "$1" fail "pattern not found"; FAILS=$((FAILS+1)); fi; }
PG() { docker exec ghostlayer-ghostit-postgres-1 psql -U ghostit -d ghostit -At -c "$1" </dev/null; }
gc() { docker run --rm --network ghostit-network --user "$(id -u):$(id -g)" -e GHOST_PG_HOST=postgres -e GHOST_PG_PASSWORD -e GHOST_CH_HOST=clickhouse -e GHOST_CH_PASSWORD \
  ghostlayer-ghostit-gcrf:latest "$@" </dev/null 2>&1 | grep -v 'unknown PostgreSQL timezone'; }
report() {
  printf '%s\n' "${RES[@]}" | HEAD_SHA="$(cd ~/ghostlayer-ghostit && git rev-parse --short HEAD)" T_START="$T_START" python3 -c '
import json, os, sys, time
steps = []
for i, l in enumerate([x.rstrip("\n") for x in sys.stdin if x.strip()], 1):
    n, s, d = (l.split("|", 2) + ["", ""])[:3]
    steps.append({"n": i, "name": n, "status": s, "detail": d})
r = {"stage": "2-live-part-B", "repo_head": os.environ["HEAD_SHA"], "seconds": int(time.time()) - int(os.environ["T_START"]),
     "summary": {k: sum(1 for s in steps if s["status"] == k) for k in ("pass", "fail")}, "steps": steps,
     "note": "second decoy read on a fresh incident; the running GCRF (simulation) proposed; nothing isolated; detection restarted once so the correlator starts a new incident"}
json.dump(r, open(os.path.expanduser("~/tr/acceptance_live_partB.json"), "w"), indent=2)
print("report written: ~/tr/acceptance_live_partB.json  pass=%d fail=%d" % (r["summary"]["pass"], r["summary"]["fail"]))'
}
cleanup() {
  echo "== cleanup =="
  [ -n "$IID2" ] && PG "UPDATE incidents SET closed = true, updated_at = now() WHERE incident_id = '$IID2'" | tail -1
  report
}
main() {
  cd ~/ghostlayer-ghostit || return 1
  set -a; . ./.env; set +a
  trap cleanup EXIT
  docker inspect -f '{{.State.Running}}' ghostit-gcrf | grep -q true || { echo "ABORT: ghostit-gcrf is not running"; return 1; }
  echo "== tidy: close open vm-test incidents and deny open proposals =="
  for pid in $(PG "SELECT proposal_id FROM isolation_proposals WHERE tenant_id='customer-test-001' AND endpoint_id='vm-test' AND status IN ('pending','approved')"); do
    gc python -m gcrf.cli isolation-deny "$pid" acceptance-run "cleared before part B" | tail -1 | cut -c1-120
  done
  PG "UPDATE incidents SET closed = true, updated_at = now() WHERE tenant_id='customer-test-001' AND host='vm-test' AND NOT closed" | tail -1
  check "the endpoint is active" active "$(PG "SELECT status FROM endpoints WHERE tenant_id='customer-test-001' AND endpoint_id='vm-test'")"
  OID1=$(PG "SELECT outcome_id FROM response_outcomes WHERE tenant_id='customer-test-001' AND verdict='true_positive' ORDER BY created_at DESC LIMIT 1")
  echo "earlier labelled case: $OID1"
  [ -n "$OID1" ] || { echo "ABORT: no true_positive case to build on (run part A first)"; rec "an earlier labelled case exists" fail ""; FAILS=$((FAILS+1)); return 1; }
  echo "== restart detection so the correlator starts a new incident =="
  docker restart ghostit-detection >/dev/null
  for i in $(seq 1 60); do sleep 2; docker logs --since 90s ghostit-detection 2>&1 | grep -q "incident bridge started" && break; done
  sleep 20
  echo "== second decoy read =="
  T0=$(PG "SELECT now()")
  docker exec ghostit-canary sh -c 'cat /var/lib/ghostit/canary/id_rsa >/dev/null' </dev/null
  IID2=""; for i in $(seq 1 40); do IID2=$(PG "SELECT incident_id FROM alerts WHERE tenant_id='customer-test-001' AND source='deception' AND ts >= '$T0' ORDER BY ts LIMIT 1"); [ -n "$IID2" ] && break; sleep 1; done
  [ -n "$IID2" ] || { echo "FAIL  no deception alert within 40 s"; rec "second decoy read becomes an alert" fail ""; FAILS=$((FAILS+1)); return 1; }
  check "the second hit started a NEW incident" true "$(PG "SELECT (created_at >= '$T0'::timestamptz)::text FROM incidents WHERE incident_id='$IID2'")"
  echo "== waiting for the running GCRF desk (30 s cycle) =="
  P=""; for i in $(seq 1 60); do P=$(PG "SELECT proposal_id FROM isolation_proposals WHERE incident_id='$IID2'"); [ -n "$P" ] && break; sleep 2; done
  [ -n "$P" ] || { echo "FAIL  no proposal within 120 s"; rec "the desk proposes for the second incident" fail ""; FAILS=$((FAILS+1)); return 1; }
  check "proposal is pending and nothing was sent" "pending|active" "$(PG "SELECT p.status||'|'||e.status FROM isolation_proposals p JOIN endpoints e ON e.tenant_id=p.tenant_id AND e.endpoint_id=p.endpoint_id WHERE p.proposal_id='$P'")"
  H=$(PG "SELECT evidence->'history'->>'advice'||'|'||coalesce(evidence->'history'->>'true_positive','')||'|'||coalesce(evidence->'history'->>'cases','') FROM isolation_proposals WHERE proposal_id='$P'")
  echo "history on the proposal: $H"
  check "the verified earlier outcome is on the proposal as advice proven" "proven" "${H%%|*}"
  echo "note: $(PG "SELECT evidence->'history'->>'note' FROM isolation_proposals WHERE proposal_id='$P'")"
  check "history only annotates: the endpoint was not isolated and no command was sent" 0 "$(PG "SELECT count(*) FROM commands WHERE tenant_id='customer-test-001' AND endpoint_id='vm-test' AND kind='isolate_network' AND created_at >= '$T0'")"
  EXPL=$(gc python -c "
import json, ghostit_db as G
from gcrf import explain as X
with G.connect() as c:
    e = X.explain(c, 'customer-test-001', '$IID2')
print(json.dumps({'earlier': e['records']['earlier_outcomes'], 'gaps': e['gaps'], 'history_sentence': [p for p in e['narrative'] if p.startswith('History:')]}, default=str))
")
  echo "$EXPL" | cut -c1-500
  has "the explanation names the earlier outcome" "$OID1" "$EXPL"
  has "the explanation states the history" "History:" "$EXPL"
  gc python -m gcrf.cli isolation-deny "$P" keerthi "acceptance part B: nothing to isolate" | tail -1 | cut -c1-120
  echo
  [ "$FAILS" = 0 ] && echo "ALL PASS" || echo "$FAILS check(s) FAILED"
  return $FAILS
}
main; rc=$?; echo "exit code: $rc"
