#!/usr/bin/env bash
# Delete expired objects from the object-store copy of the archive (see db/objstore_retention.py). Dry run unless --apply.
# usage: scripts/objstore_retention.sh [--apply] [--force]     periods: GHOST_RETENTION_RAW_DAYS (90), GHOST_RETENTION_ALERT_DAYS (365)
main() {
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  obj="${GHOST_OBJSTORE_DIR:-/etc/ghostit/objstore}"; net="${GHOST_REPL_NETWORK:-ghostit-network}"
  docker run --rm --network "$net" --user "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
    -e GHOST_RETENTION_RAW_DAYS -e GHOST_RETENTION_ALERT_DAYS \
    -v "$obj/s3.json":/s3.json:ro \
    -v "$root/db/objstore_erase.py":/app/objstore_erase.py:ro -v "$root/db/objstore_retention.py":/app/objstore_retention.py:ro \
    --entrypoint python3 ghostit-replicator -B /app/objstore_retention.py --creds /s3.json "$@" </dev/null
}
main "$@"
