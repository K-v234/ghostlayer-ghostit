#!/bin/bash
# Credentials come from the environment (or ./.env): GHOST_API_KEY. Nothing secret is stored in this file.
set -u
cd ~/ghostlayer-ghostit || exit 1
sudo -v || exit 1
P=0; F=0
ok()  { echo "  PASS: $1"; P=$((P+1)); }
bad() { echo "  FAIL: $1"; F=$((F+1)); }
echo "== build: agent (debug) and control image"
( cd agent/rust && timeout 1500 cargo build > ~/tr/agent_build_trust.txt 2>&1 ) && ok "agent built" || { bad "agent build failed"; tail -8 ~/tr/agent_build_trust.txt; exit 1; }
FS="-f docker-compose.yml -f docker-compose.blueprint.yml -f docker-compose.postgres.yml -f docker-compose.clickhouse.yml -f docker-compose.gcrf.yml -f docker-compose.control.yml"
sudo docker compose -p ghostlayer-ghostit $FS up -d --build --no-deps control > /dev/null 2>&1
for i in $(seq 1 12); do [ "$(docker inspect ghostit-control --format '{{.State.Health.Status}}' 2>/dev/null)" = healthy ] && break; sleep 5; done
[ "$(docker inspect ghostit-control --format '{{.State.Health.Status}}')" = healthy ] && ok "control rebuilt and healthy" || { bad "control not healthy"; exit 1; }
IMG=$(docker inspect ghostit-control --format '{{.Config.Image}}')
eval "$(grep -E '^(REPO|PKI|BPF)=' ~/agent_cmd_e2e.sh)"
T=/tmp/command_trust_drill.json; O=/tmp/command_trust_orig.json
cp $REPO/control/trust/command_trust.json $O; cp $O $T; chmod 644 $O $T
SIGNER=$(docker exec ghostit-gcrf printenv GCRF_COMMAND_SIGNER 2>/dev/null); SIGNER=${SIGNER:-ghost-command-key-1}
python3 -c "import json,sys; sys.exit(0 if '$SIGNER' in json.load(open('$T')) else 1)" || { bad "signer $SIGNER is not in the trust file"; exit 1; }
echo "  signer under test: $SIGNER"
ctl() { docker run --rm --user "$(id -u):$(id -g)" --entrypoint python -e PYTHONDONTWRITEBYTECODE=1 -v "$PWD":/w:ro -v /tmp:/tmp -w /w $IMG -m control.trustctl "$@" 2>&1 | tail -2; }
sudo pkill -x ghost-agent; sleep 2
sudo rm -rf /tmp/agent-outbox-v2 /tmp/agent-control-state
sudo env GHOST_TRANSPORT=grpc GHOST_BPF_OBJ="$BPF" \
  GHOST_GW_URL=https://localhost:9443 GHOST_GW_DOMAIN=localhost \
  GHOST_GW_CA=$PKI/ca.crt GHOST_GW_CERT=$PKI/agents/customer-test-001__vm-test.crt GHOST_GW_KEY=$PKI/agents/customer-test-001__vm-test.key \
  GHOST_OUTBOX_DIR=/tmp/agent-outbox-v2 GHOST_CONTROL_URL=https://localhost:9444 \
  GHOST_COMMAND_TRUST=$T GHOST_CONTROL_STATE_DIR=/tmp/agent-control-state \
  GHOST_IGNORE_CGROUPS_FILE=/etc/ghostit/ignored_cgroups.list \
  GHOST_API_KEY="${GHOST_API_KEY:?set GHOST_API_KEY in the environment (or ./.env) before running}" GHOST_CUSTOMER_ID=customer-test-001 RUST_LOG=info \
  timeout -s KILL 1500 $REPO/agent/rust/target/debug/ghost-agent --interactive > /tmp/agent_trust.log 2>&1 &
sleep 14
pgrep -x ghost-agent >/dev/null && ok "agent running on the copied trust file" || { bad "agent did not start"; tail -5 /tmp/agent_trust.log; exit 1; }
SEND='
import json, sys
from gcrf.executor import CommandChannel, ActionFailed, ChannelError
ch = CommandChannel.from_env()
if ch is None:
    print("NOKEY"); sys.exit()
try:
    print("DONE", json.dumps(ch.send("customer-test-001", "vm-test", "ping", {"echo": sys.argv[1]}, wait_s=45), sort_keys=True))
except ActionFailed as e:
    print("FAILED", json.dumps(e.result, sort_keys=True))
except ChannelError as e:
    print("CHANNEL", str(e))
'
ping_() { docker exec -w /app ghostit-gcrf python -c "$SEND" "$1" 2>&1 | tail -1; }
echo "== 1. baseline"; R=$(ping_ base); echo "  $R"
case "$R" in 'DONE {"pong": "base"}') ok "ping works";; *) bad "baseline: $R";; esac
echo "== 2. expire the signer (not_after one minute in the past), no restart"
ctl expire --trust $T --signer "$SIGNER" --not-after "$(date -u -d '-1 min' +%Y-%m-%dT%H:%M:%SZ)"; sleep 12
R=$(ping_ exp); echo "  $R"
case "$R" in FAILED*signer_expired*) ok "expired signer refused: signer_expired";; *) bad "expiry: $R";; esac
echo "== 3. original file back: commands work again (reload in the other direction)"
cp $O $T; sleep 12; R=$(ping_ back); echo "  $R"
case "$R" in 'DONE {"pong": "back"}') ok "signer usable again after restore";; *) bad "restore: $R";; esac
echo "== 4. revoke the signer"
ctl revoke --trust $T --signer "$SIGNER"; sleep 12
R=$(ping_ rev); echo "  $R"
case "$R" in FAILED*signer_revoked*) ok "revoked signer refused: signer_revoked";; *) bad "revocation: $R";; esac
echo "== 5. a BROKEN edit must not un-revoke the key"
echo 'this is not json' > $T; sleep 12
R=$(ping_ junk); echo "  $R"
case "$R" in FAILED*signer_revoked*) ok "still revoked after an unusable trust file";; *) bad "broken edit: $R";; esac
grep -c 'unusable: keeping the previous trust' /tmp/agent_trust.log | sed 's/^/  agent log lines about the bad edit: /'
echo "== 6. restore the original"
cp $O $T; sleep 12; R=$(ping_ final); echo "  $R"
case "$R" in 'DONE {"pong": "final"}') ok "working again";; *) bad "final: $R";; esac
echo "== 7. refused commands left no trace in the agent's execution state"
sudo grep -c -E 'signer_(expired|revoked)' /tmp/agent-control-state/executed.log 2>/dev/null | sed 's/^/  executed.log lines mentioning a signer refusal (expect 0): /'
echo; echo "RESULT: $P passed, $F failed"
echo "(agent left running on the COPY of the trust file; it stops itself after 1500 s)"
