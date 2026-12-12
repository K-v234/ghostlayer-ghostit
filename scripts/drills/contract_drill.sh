#!/bin/bash
# Credentials come from the environment: GHOST_API_KEY and, for the GCRF drills, GCRF_DRILL_PASS. Nothing secret is stored in this file.
set -u
cd ~/ghostlayer-ghostit || exit 1
sudo -v || exit 1
P=0; F=0
ok()  { echo "  PASS: $1"; P=$((P+1)); }
bad() { echo "  FAIL: $1"; F=$((F+1)); }
eval "$(grep -E '^(REPO|PKI|BPF)=' ~/agent_cmd_e2e.sh)"
sudo pkill -x ghost-agent; sleep 2
sudo rm -rf /tmp/agent-outbox-v2 /tmp/agent-control-state
sudo env GHOST_TRANSPORT=grpc GHOST_BPF_OBJ="$BPF" \
  GHOST_GW_URL=https://localhost:9443 GHOST_GW_DOMAIN=localhost \
  GHOST_GW_CA=$PKI/ca.crt GHOST_GW_CERT=$PKI/agents/customer-test-001__vm-test.crt GHOST_GW_KEY=$PKI/agents/customer-test-001__vm-test.key \
  GHOST_OUTBOX_DIR=/tmp/agent-outbox-v2 GHOST_CONTROL_URL=https://localhost:9444 \
  GHOST_COMMAND_TRUST=$REPO/control/trust/command_trust.json GHOST_CONTROL_STATE_DIR=/tmp/agent-control-state \
  GHOST_IGNORE_CGROUPS_FILE=/etc/ghostit/ignored_cgroups.list \
  GHOST_API_KEY="${GHOST_API_KEY:?set GHOST_API_KEY in the environment before running}" GHOST_CUSTOMER_ID=customer-test-001 RUST_LOG=info \
  timeout -s KILL 1500 $REPO/agent/rust/target/debug/ghost-agent --interactive > /tmp/agent_contract.log 2>&1 &
sleep 14
pgrep -x ghost-agent >/dev/null && ok "agent running (rebuilt binary, no fault injection)" || { bad "agent did not start"; tail -5 /tmp/agent_contract.log; exit 1; }
SEND='
import json, sys
from gcrf.executor import CommandChannel, ActionFailed, ChannelError
ch = CommandChannel.from_env()
if ch is None:
    print("NOKEY"); sys.exit()
action, params, ver = sys.argv[1], json.loads(sys.argv[2]), json.loads(sys.argv[3])
try:
    print("DONE", json.dumps(ch.send("customer-test-001", "vm-test", action, params, wait_s=45, verification=ver or None), sort_keys=True))
except ActionFailed as e:
    print("FAILED", json.dumps(e.result, sort_keys=True))
except ChannelError as e:
    print("CHANNEL", str(e))
'
send() { docker exec -w /app ghostit-gcrf python -c "$SEND" "$1" "$2" "$3" 2>&1 | tail -1; }
echo "== 1. no verification list: behaves exactly as before"
R=$(send ping '{"echo":"c1"}' '[]'); echo "  $R"
case "$R" in 'DONE {"pong": "c1"}') ok "plain ping done, result unchanged";; *) bad "plain ping: $R";; esac
echo "== 2. verification [ack]: proven"
R=$(send ping '{"echo":"c2"}' '["ack"]'); echo "  $R"
case "$R" in DONE*'"verified": {"ack": true}'*) ok "ack proven and reported";; *) bad "ack: $R";; esac
echo "== 3. verification [ack, nope]: 'nope' cannot be proven, so the command must be reported FAILED"
R=$(send ping '{"echo":"c3"}' '["ack","nope"]'); echo "  $R"
case "$R" in FAILED*'"verification_failed": ["nope"]'*) ok "unproven name -> failed with verification_failed [nope]";; *) bad "contract: $R";; esac
echo "== 4. probe_collector with a real contract [collector_up, probe_event_seen]"
R=$(send probe_collector '{}' '["collector_up","probe_event_seen"]'); echo "  $R"
case "$R" in DONE*'"collector_up": true'*'"probe_event_seen": true'*'"verified"'*) ok "real collector predicates proven by the agent";; *) bad "probe contract: $R";; esac
echo "== 5. database record"
docker exec -i ghostlayer-ghostit-postgres-1 sh -c 'psql -U "$POSTGRES_USER" -d ghostit -At' <<'SQL'
select kind || ' | ' || status || ' | ' || coalesce(result->>'reason','-') || ' | ' || coalesce(result->'verification_failed'->>0,'-')
from commands where endpoint_id = 'vm-test' and created_at > now() - interval '10 minutes' and kind in ('ping','probe_collector') order by created_at;
SQL
N=$(docker exec -i ghostlayer-ghostit-postgres-1 sh -c 'psql -U "$POSTGRES_USER" -d ghostit -At' <<'SQL'
select count(*) from commands where endpoint_id = 'vm-test' and created_at > now() - interval '10 minutes' and status = 'failed' and result ? 'verification_failed';
SQL
)
[ "$N" = "1" ] && ok "exactly one command stored as failed with verification_failed" || bad "failed-with-contract rows: $N"
echo "== 6. agent log: clock handling"
grep -i -E 'disagree|server sent no time|clock' /tmp/agent_contract.log | head -3 | cut -c1-200
grep -qi -E 'disagree|clock_skew' /tmp/agent_contract.log && bad "agent reports a clock disagreement" || ok "no clock disagreement: commands ran under both clocks"
echo; echo "RESULT: $P passed, $F failed"; echo "(agent left running; it stops by itself after 1500 s)"
