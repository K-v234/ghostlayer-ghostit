#!/usr/bin/env bash
# One breach-notification sending pass, run inside the dashboard-api container (CMP-04). Does nothing but report unless GHOST_BREACH_SEND=1
# is set in that container (docker-compose.breach.yml). Meant for scripts/systemd/ghostit-breach-send.timer.
set -eu
c=$(docker ps --filter "label=com.docker.compose.service=dashboard-api" --format '{{.Names}}' | head -1)
[ -n "$c" ] || { echo "the dashboard-api container is not running"; exit 1; }
exec docker exec "$c" python -m compliance.breach_send
