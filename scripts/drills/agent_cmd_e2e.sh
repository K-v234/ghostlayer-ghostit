#!/bin/bash
# Credentials come from the environment (or ./.env): GHOST_API_KEY. Nothing secret is stored in this file.
# STALE: this helper signs with ghost-command-key-1 (/keys/command.key), which expired on 2026-11-26; that key file was retired on 2026-12-12. Its own end-to-end run needs a key-2 signing path (key-2 is HSM-sealed). The REPO, PKI and BPF values the drills read from it are unaffected.
sudo -v || exit 1
set -u
REPO=~/ghostlayer-ghostit
PKI=/etc/ghostit/secrets/pki
BPF=$(find ~/ghostlayer ~/ghostlayer-ghostit -name 'ghost_agent.bpf.o' 2>/dev/null | head -1)
[ -z "$BPF" ] && { echo "NO ghost_agent.bpf.o FOUND - tell me"; exit 1; }
cd $REPO
C="docker compose -f docker-compose.yml -f docker-compose.blueprint.yml -f docker-compose.postgres.yml -f docker-compose.clickhouse.yml -f docker-compose.gcrf.yml -f docker-compose.control.yml"
RUN="$C run --rm --no-deps --user $(id -u):$(id -g) -v $REPO/control/trust:/app/control/trust -v $HOME/.ghostit-keys:/keys control"
K="--key /keys/command.key --signer ghost-command-key-1"
sudo rm -rf /tmp/agent-outbox-v2 /tmp/agent-control-state
sudo env GHOST_TRANSPORT=grpc GHOST_BPF_OBJ="$BPF" \
  GHOST_GW_URL=https://localhost:9443 GHOST_GW_DOMAIN=localhost \
  GHOST_GW_CA=$PKI/ca.crt \
  GHOST_GW_CERT=$PKI/agents/customer-test-001__vm-test.crt \
  GHOST_GW_KEY=$PKI/agents/customer-test-001__vm-test.key \
  GHOST_OUTBOX_DIR=/tmp/agent-outbox-v2 \
  GHOST_CONTROL_URL=https://localhost:9444 \
  GHOST_COMMAND_TRUST=$REPO/control/trust/command_trust.json \
  GHOST_CONTROL_STATE_DIR=/tmp/agent-control-state \
  GHOST_API_KEY="${GHOST_API_KEY:?set GHOST_API_KEY in the environment (or ./.env) before running}" GHOST_CUSTOMER_ID=customer-test-001 RUST_LOG=info \
  timeout -s KILL 50 $REPO/agent/rust/target/debug/ghost-agent --interactive > /tmp/agent_cmd_e2e.log 2>&1 &
sleep 12
echo "== control plane sends signed commands to the running agent =="
$RUN python -m control.cli enqueue customer-test-001 vm-test ping $K --params '{"echo":"command channel is live"}' --actor keerthi 2>&1 | tail -1
$RUN python -m control.cli enqueue customer-test-001 vm-test report_status $K --actor keerthi 2>&1 | tail -1
echo "-- isolate_network must be refused by the default policy:"
$RUN python -m control.cli enqueue customer-test-001 vm-test isolate_network $K --actor keerthi 2>&1 | tail -2
sleep 18
wait
echo "== results =="
$RUN python -m control.cli list customer-test-001 vm-test -n 4
echo "== agent log (command channel lines) =="
grep -E "command channel|command processed" /tmp/agent_cmd_e2e.log | cut -c1-230
echo "== agent replay-protection file =="
sudo cut -c1-110 /tmp/agent-control-state/executed.log
