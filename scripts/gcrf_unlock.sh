#!/usr/bin/env bash
# After a reboot GCRF is already running by itself WITHOUT its command keys (it observes and diagnoses but cannot act).
# This unseals the keys into RAM (you type the token PIN; run it directly in a terminal, never behind a pipe) and restarts GCRF so it
# loads them, then shows that it is healthy and still in simulation. Run from anywhere.
set -eu
cd "$(dirname "$0")/.."
bash scripts/unseal_command_keys.sh
D="${XDG_RUNTIME_DIR:-/run/user/$(id -u)}/ghostit"
[ -s "$D/command2.key" ] && [ -s "$D/command2.key.mldsa" ] || { echo "ABORT: the key files are missing after unsealing"; exit 1; }
docker restart ghostit-gcrf >/dev/null
for i in $(seq 1 30); do
  s=$(docker inspect -f '{{.State.Status}}/{{.State.Health.Status}}' ghostit-gcrf 2>/dev/null || true)
  [ "$s" = "running/healthy" ] && break
  sleep 3
done
echo "gcrf: $s"
echo "GCRF_ACTIONS_ENABLED=$(docker exec ghostit-gcrf printenv GCRF_ACTIONS_ENABLED)"
docker exec ghostit-gcrf sh -c 'test -s /run/gcrf/keys/command2.key && test -s /run/gcrf/keys/command2.key.mldsa && echo "command keys visible inside the container: yes"'
docker logs --since 2m ghostit-gcrf 2>&1 | grep -E "GCRF started" | tail -1
