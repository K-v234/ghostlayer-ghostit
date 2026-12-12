#!/bin/bash
# Credentials come from the environment: GHOST_API_KEY and, for the GCRF drills, GCRF_DRILL_PASS. Nothing secret is stored in this file.
set -u
cd ~/ghostlayer-ghostit || exit 1
sudo -v || exit 1
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
P=0; F=0
ok()  { echo "  PASS: $1"; P=$((P+1)); }
bad() { echo "  FAIL: $1"; F=$((F+1)); }
echo "== build: agent (debug) with the anchor check"
( cd agent/rust && timeout 1500 cargo build > ~/tr/agent_build_anchor.txt 2>&1 ) && ok "agent built" || { bad "agent build failed"; tail -8 ~/tr/agent_build_anchor.txt; exit 1; }
[ "$(docker inspect ghostit-control --format '{{.State.Health.Status}}' 2>/dev/null)" = healthy ] && ok "control healthy" || { bad "control not healthy"; exit 1; }
eval "$(grep -E '^(REPO|PKI|BPF)=' ~/agent_cmd_e2e.sh)"
T=/tmp/command_trust_anchor.json; O=/tmp/command_trust_anchor_orig.json
cp $REPO/control/trust/command_trust.json $O; cp $O $T
cp $REPO/control/trust/command_trust.json.trust.sig $T.trust.sig; cp $T.trust.sig $O.trust.sig
chmod 644 $O $T $T.trust.sig $O.trust.sig
ANCHOR=$REPO/control/trust/command_trust.anchor.json
SIGNER=$(docker exec ghostit-gcrf printenv GCRF_COMMAND_SIGNER 2>/dev/null); SIGNER=${SIGNER:-ghost-command-key-2}
python3 -c "import json,sys; sys.exit(0 if '$SIGNER' in json.load(open('$T')) else 1)" || { bad "signer $SIGNER is not in the trust file"; exit 1; }
echo "  signer under test: $SIGNER"
start_agent() {
  sudo pkill -x ghost-agent; sleep 2
  sudo rm -rf /tmp/agent-outbox-v2 /tmp/agent-control-state
  sudo env GHOST_TRANSPORT=grpc GHOST_BPF_OBJ="$BPF" \
    GHOST_GW_URL=https://localhost:9443 GHOST_GW_DOMAIN=localhost \
    GHOST_GW_CA=$PKI/ca.crt GHOST_GW_CERT=$PKI/agents/customer-test-001__vm-test.crt GHOST_GW_KEY=$PKI/agents/customer-test-001__vm-test.key \
    GHOST_OUTBOX_DIR=/tmp/agent-outbox-v2 GHOST_CONTROL_URL=https://localhost:9444 \
    GHOST_COMMAND_TRUST=$T GHOST_COMMAND_TRUST_ANCHOR=$ANCHOR GHOST_CONTROL_STATE_DIR=/tmp/agent-control-state \
    GHOST_IGNORE_CGROUPS_FILE=/etc/ghostit/ignored_cgroups.list \
    GHOST_API_KEY="${GHOST_API_KEY:?set GHOST_API_KEY in the environment before running}" GHOST_CUSTOMER_ID=customer-test-001 RUST_LOG=info \
    timeout -s KILL 1500 $REPO/agent/rust/target/debug/ghost-agent --interactive > "$1" 2>&1 &
  sleep 14
}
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

echo "== 1. signed trust file + anchor: the command channel starts and works"
start_agent /tmp/agent_anchor1.log
pgrep -x ghost-agent >/dev/null && ok "agent running with the anchor set" || { bad "agent did not start"; tail -5 /tmp/agent_anchor1.log; exit 1; }
R=$(ping_ base); echo "  $R"
case "$R" in 'DONE {"pong": "base"}') ok "ping works on a validly signed trust file";; *) bad "baseline: $R";; esac

echo "== 2. the signer's key is swapped in the file but the signature is old (the attack)"
python3 - <<PYEOF
import json
d = json.load(open("$T"))
d["$SIGNER"]["ed25519"] = "11" * 32
json.dump(d, open("$T", "w"))
PYEOF
sleep 12
R=$(ping_ swap); echo "  $R"
case "$R" in 'DONE {"pong": "swap"}') ok "tampered file ignored: the real signer still works (previous trust kept)";; *) bad "swap: $R";; esac
N=$(grep -c 'unusable: keeping the previous trust' /tmp/agent_anchor1.log); echo "  agent log lines about the refused edit: $N"
[ "$N" -ge 1 ] && ok "agent logged the refused edit" || bad "no log line about the refused edit"

echo "== 3. the original, validly signed file is restored: accepted again"
cp $O $T; cp $O.trust.sig $T.trust.sig; sleep 12
R=$(ping_ back); echo "  $R"
case "$R" in 'DONE {"pong": "back"}') ok "works after restore";; *) bad "restore: $R";; esac
N=$(grep -c 'command trust file reloaded' /tmp/agent_anchor1.log); echo "  'trust file reloaded' lines: $N"
[ "$N" -ge 1 ] && ok "reload of the signed file logged" || bad "no reload line"

echo "== 4. start with a TAMPERED trust file: the command channel must not start"
python3 - <<PYEOF
import json
d = json.load(open("$O"))
d["$SIGNER"]["ed25519"] = "11" * 32
json.dump(d, open("$T", "w"))
PYEOF
start_agent /tmp/agent_anchor2.log
N=$(grep -c 'trust file refused' /tmp/agent_anchor2.log); echo "  'trust file refused' lines: $N"
[ "$N" -ge 1 ] && ok "tampered trust file refused at startup" || { bad "startup did not refuse (see log)"; grep -i -E 'trust|control' /tmp/agent_anchor2.log | head -4 | cut -c1-200; }
R=$(ping_ nochan); echo "  $R"
case "$R" in DONE*) bad "a command ran with a refused trust file: $R";; *) ok "no command executed";; esac

echo "== 5. start with the signature file MISSING"
cp $O $T; rm -f $T.trust.sig
start_agent /tmp/agent_anchor3.log
N=$(grep -c -E 'trust.sig|trust file refused' /tmp/agent_anchor3.log); echo "  refusal lines: $N"
[ "$N" -ge 1 ] && ok "missing signature refused at startup" || { bad "startup did not refuse (see log)"; grep -i -E 'trust|control' /tmp/agent_anchor3.log | head -4 | cut -c1-200; }

echo "== 6. restore: signed copy back, agent restarted"
cp $O $T; cp $O.trust.sig $T.trust.sig
start_agent /tmp/agent_anchor4.log
R=$(ping_ final); echo "  $R"
case "$R" in 'DONE {"pong": "final"}') ok "working again";; *) bad "final: $R";; esac
echo; echo "RESULT: $P passed, $F failed"
echo "(agent left running on the COPY of the trust file with the anchor; it stops itself after 1500 s)"
