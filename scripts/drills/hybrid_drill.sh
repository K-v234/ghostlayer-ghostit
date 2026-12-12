#!/bin/bash
# Credentials come from the environment (or ./.env): GHOST_API_KEY. Nothing secret is stored in this file.
set -u
cd ~/ghostlayer-ghostit || exit 1
sudo -v || exit 1
P=0; F=0
ok()  { echo "  PASS: $1"; P=$((P+1)); }
bad() { echo "  FAIL: $1"; F=$((F+1)); }
eval "$(grep -E '^(REPO|PKI|BPF)=' ~/agent_cmd_e2e.sh)"

echo "== 1. rebuild gcrf + control images (new signing code, dilithium-py) and the agent"
FS="-f docker-compose.yml -f docker-compose.blueprint.yml -f docker-compose.postgres.yml -f docker-compose.clickhouse.yml -f docker-compose.gcrf.yml -f docker-compose.control.yml"
sudo docker compose -p ghostlayer-ghostit $FS config -q 2>&1 | head -3
sudo docker compose -p ghostlayer-ghostit $FS up -d --build --no-deps gcrf control 2>&1 | tail -4
for i in $(seq 1 12); do
  H=$(docker inspect ghostit-gcrf --format '{{.State.Health.Status}}' 2>/dev/null); [ "$H" = healthy ] && break; sleep 5
done
echo "  gcrf health: $H"
docker exec ghostit-gcrf python -c "import dilithium_py; print('dilithium_py ok')" 2>&1 | tail -1 | grep -q 'dilithium_py ok' && ok "gcrf image has the ML-DSA library" || bad "gcrf image lacks dilithium_py"
( cd agent/rust && cargo build 2>&1 | tail -n 2 )

echo "== 2. throwaway hybrid signer + COPY of the trust file"
rm -rf /tmp/hd && mkdir -p /tmp/hd
python3 - <<'EOPY'
import json, os, sys
sys.path.insert(0, "control")
import signing
ed_priv, ed_pub = signing.generate_keypair()
pq_sk, pq_pk = signing.generate_mldsa_keypair()
open("/tmp/hd/hd.key", "w").write(ed_priv + "\n")
open("/tmp/hd/hd.key.mldsa", "w").write(pq_sk + "\n")
t = json.load(open("control/trust/command_trust.json"))
t["hybrid-drill"] = {"ed25519": ed_pub, "ml-dsa-65": pq_pk}
json.dump(t, open("/tmp/command_trust_hybrid.json", "w"), indent=2, sort_keys=True)
print("signers in the trust COPY:", sorted(t))
EOPY
chmod 644 /tmp/hd/* /tmp/command_trust_hybrid.json
docker cp /tmp/hd ghostit-gcrf:/tmp/hd

echo "== 3. agent on the trust copy"
sudo pkill -x ghost-agent; sleep 2
sudo rm -rf /tmp/agent-outbox-v2 /tmp/agent-control-state
sudo env GHOST_TRANSPORT=grpc GHOST_BPF_OBJ="$BPF" \
  GHOST_GW_URL=https://localhost:9443 GHOST_GW_DOMAIN=localhost \
  GHOST_GW_CA=$PKI/ca.crt GHOST_GW_CERT=$PKI/agents/customer-test-001__vm-test.crt GHOST_GW_KEY=$PKI/agents/customer-test-001__vm-test.key \
  GHOST_OUTBOX_DIR=/tmp/agent-outbox-v2 GHOST_CONTROL_URL=https://localhost:9444 \
  GHOST_COMMAND_TRUST=/tmp/command_trust_hybrid.json GHOST_CONTROL_STATE_DIR=/tmp/agent-control-state \
  GHOST_IGNORE_CGROUPS_FILE=/etc/ghostit/ignored_cgroups.list \
  GHOST_API_KEY="${GHOST_API_KEY:?set GHOST_API_KEY in the environment (or ./.env) before running}" GHOST_CUSTOMER_ID=customer-test-001 RUST_LOG=info \
  timeout -s KILL 1500 $REPO/agent/rust/target/debug/ghost-agent --interactive > /tmp/agent_hybrid.log 2>&1 &
sleep 14
pgrep -x ghost-agent >/dev/null && ok "agent running on the hybrid trust copy" || { bad "agent did not start"; tail -5 /tmp/agent_hybrid.log; exit 1; }

SEND='
import json, sys
from gcrf.executor import CommandChannel, ActionFailed, ChannelError
ch = CommandChannel.from_env()
if ch is None:
    print("NOKEY"); sys.exit()
try:
    print("DONE", json.dumps(ch.send("customer-test-001", "vm-test", "ping", {"echo": sys.argv[1]}, wait_s=25), sort_keys=True))
except ActionFailed as e:
    print("FAILED", json.dumps(e.result, sort_keys=True))
except ChannelError as e:
    print("CHANNEL", str(e)[:120])
'
hy() { docker exec -w /app -e GCRF_COMMAND_SIGNER=hybrid-drill -e GCRF_COMMAND_KEY_FILE=/tmp/hd/hd.key "$@" ghostit-gcrf python -c "$SEND" "$ARG" 2>&1 | tail -1; }

echo "== 4. the current production key, unchanged path"
R=$(docker exec -w /app ghostit-gcrf python -c "$SEND" prod 2>&1 | tail -1); echo "  $R"
case "$R" in 'DONE {"pong": "prod"}') ok "Ed25519-only production signer still works";; *) bad "production path: $R";; esac

echo "== 5. hybrid signer, both signatures"
ARG=hyb; R=$(hy -e GCRF_COMMAND_MLDSA_KEY_FILE=/tmp/hd/hd.key.mldsa); echo "  $R"
case "$R" in 'DONE {"pong": "hyb"}') ok "hybrid-signed command executed by the agent";; *) bad "hybrid: $R";; esac

echo "== 6. downgrade: the hybrid signer signs with Ed25519 only"
ARG=dng; R=$(hy); echo "  $R"
case "$R" in DONE*) bad "downgrade was EXECUTED";; *) ok "Ed25519-only signature for a hybrid signer was not executed";; esac

echo "== 7. hybrid signature with one flipped ML-DSA byte"
FLIP='
import sys
sys.path.insert(0, "/app")
from control import signing
orig = signing.sign
def bad(text, priv, pq=None):
    h = bytearray(bytes.fromhex(orig(text, priv, pq))); h[200] ^= 1; return h.hex()
signing.sign = bad
exec(open("/tmp/send.py").read())
'
echo "$SEND" | docker exec -i ghostit-gcrf sh -c 'cat > /tmp/send.py'
ARG=flp; R=$(docker exec -w /app -e GCRF_COMMAND_SIGNER=hybrid-drill -e GCRF_COMMAND_KEY_FILE=/tmp/hd/hd.key -e GCRF_COMMAND_MLDSA_KEY_FILE=/tmp/hd/hd.key.mldsa ghostit-gcrf python -c "$FLIP" "$ARG" 2>&1 | tail -1); echo "  $R"
case "$R" in DONE*) bad "tampered hybrid signature was EXECUTED";; *) ok "tampered ML-DSA half was not executed";; esac

echo "== 8. evidence"
N=$(grep -c 'bad_signature' /tmp/agent_hybrid.log); echo "  agent log bad_signature lines: $N"
[ "$N" -ge 2 ] && ok "agent refused both attacks as bad_signature" || bad "expected >= 2 bad_signature lines, saw $N"
docker exec -i ghostlayer-ghostit-postgres-1 sh -c 'psql -U "$POSTGRES_USER" -d ghostit -At -c "SELECT signer, length(signature), status FROM commands WHERE signer = '"'"'hybrid-drill'"'"' ORDER BY 1,2" ' 2>&1 | head -6
docker exec ghostit-gcrf rm -rf /tmp/hd /tmp/send.py; rm -rf /tmp/hd
echo "== RESULT: $P passed, $F failed (the agent keeps running on the trust COPY for up to 25 min; repo trust file untouched)"
