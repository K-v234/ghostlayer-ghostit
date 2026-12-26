#!/usr/bin/env bash
# Daily housekeeping, run inside the dashboard-api container: (1) retry erasures that failed or died half-way, (2) apply data retention.
# Opt-in: does nothing unless /etc/ghostit/housekeeping.env exists. Retention deletes NOTHING for a table until that file sets its period, e.g.
#   GHOST_RETENTION_DAYS_ALERTS=365   GHOST_RETENTION_DAYS_FL_UPDATES=180   GHOST_RETENTION_DAYS_OUTCOMES=730   GHOST_RETENTION_DAYS_GCRF_RECOVERIES=365
# Set GHOST_HOUSEKEEPING_DRY_RUN=1 in that file to only count what would go. The file holds periods, not secrets.
# Meant for scripts/systemd/ghostit-housekeeping.timer.
set -eu
envfile="${GHOST_HOUSEKEEPING_ENV:-/etc/ghostit/housekeeping.env}"
[ -f "$envfile" ] || { echo "housekeeping is off: $envfile does not exist"; exit 0; }
c=$(docker ps --filter "label=com.docker.compose.service=dashboard-api" --format '{{.Names}}' | head -1)
[ -n "$c" ] || { echo "the dashboard-api container is not running"; exit 1; }
rc=0
docker exec "$c" python -c "
import json
from compliance.erasure_api import ErasureAPI
out = ErasureAPI().retry_failed()
print(json.dumps([{'erasure_id': r.erasure_id, 'status': r.status} for r in out]))
" || rc=1
if grep -q '^GHOST_HOUSEKEEPING_DRY_RUN=1' "$envfile"; then flag=""; else flag="--apply"; fi
docker exec --env-file "$envfile" "$c" python /app/db/retention.py $flag || rc=1
exit $rc
