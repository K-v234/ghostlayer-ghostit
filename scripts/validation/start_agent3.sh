#!/usr/bin/env bash
# Restarts the Ghost IT agent WITH the self-noise cgroup exclusion (the fixed launcher), then records when quiet evaluation data may start.
# Run:  bash ~/start_agent2.sh 2>&1 | tee ~/start_agent2_out.txt
set -u
REPO=$HOME/ghostlayer-ghostit; cd "$REPO" || exit 1
set -a; . ./.env; set +a
eval "$(grep -E '^(REPO|PKI|BPF)=' ~/agent_cmd_e2e.sh)"
sudo -v || exit 1
sudo pkill -x ghost-agent; sudo pkill -f gen_ignored_cgroups.sh; sleep 2
sudo env GHOST_IGNORE_EXTRA_UNITS="docker.service containerd.service" bash agent/tools/gen_ignored_cgroups.sh && echo "ignored cgroups: $(sudo wc -l < /etc/ghostit/ignored_cgroups.list)"
( sudo timeout -s KILL 1500 env GHOST_IGNORE_EXTRA_UNITS="docker.service containerd.service" bash agent/tools/gen_ignored_cgroups.sh --watch >/dev/null 2>&1 & )
sudo rm -rf /tmp/agent-outbox-v2 /tmp/agent-control-state
sudo env GHOST_TRANSPORT=grpc GHOST_BPF_OBJ="$BPF" \
  GHOST_GW_URL=https://localhost:9443 GHOST_GW_DOMAIN=localhost \
  GHOST_GW_CA=$PKI/ca.crt GHOST_GW_CERT=$PKI/agents/customer-test-001__vm-test.crt GHOST_GW_KEY=$PKI/agents/customer-test-001__vm-test.key \
  GHOST_OUTBOX_DIR=/tmp/agent-outbox-v2 GHOST_CONTROL_URL=https://localhost:9444 \
  GHOST_COMMAND_TRUST=$REPO/control/trust/command_trust.json GHOST_CONTROL_STATE_DIR=/tmp/agent-control-state \
  GHOST_IGNORE_CGROUPS_FILE=/etc/ghostit/ignored_cgroups.list \
  GHOST_COALESCE_WINDOW_MS="${GHOST_COALESCE_WINDOW_MS:-1000}" GHOST_RATE_LIMIT_PER_PID="${GHOST_RATE_LIMIT_PER_PID:-0}" GHOST_API_KEY=unused GHOST_CUSTOMER_ID=customer-test-001 RUST_LOG=info \
  timeout -s KILL 1500 $REPO/agent/rust/target/debug/ghost-agent --interactive > /tmp/agent_selfnoise2.log 2>&1 &
sleep 8; grep -E "ignored cgroups|not applied|attached" /tmp/agent_selfnoise2.log | cut -c1-160 | tail -3
# evaluation data starts once the old backlog has drained: wait for ingest lag under 5 s, then add 60 s
