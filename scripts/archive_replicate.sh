#!/usr/bin/env bash
# Replicate closed Parquet hour folders to the object store. Dry run unless --apply (see archive_replicate.py --help).
# usage: scripts/archive_replicate.sh [--apply] [--limit N] [--lock-days N]
main() {
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  obj="${GHOST_OBJSTORE_DIR:-/etc/ghostit/objstore}"; state="${GHOST_REPLICATION_STATE:-/var/lib/ghostit-replication}"
  [ -d "$state" ] || { echo "missing state dir $state"; return 1; }
  # A second target (off-host copy): GHOST_REPL_ENDPOINT / _BUCKET / _REGION / _CREDS / _NETWORK, plus its own GHOST_REPLICATION_STATE.
  # The archive key is the same file, so one offline backup of it restores either copy.
  net="${GHOST_REPL_NETWORK:-ghostit-network}"; creds="${GHOST_REPL_CREDS:-$obj/s3.json}"; extra=()
  [ -n "${GHOST_REPL_ENDPOINT:-}" ] && extra+=(--endpoint "$GHOST_REPL_ENDPOINT")
  [ -n "${GHOST_REPL_BUCKET:-}" ] && extra+=(--bucket "$GHOST_REPL_BUCKET")
  [ -n "${GHOST_REPL_REGION:-}" ] && extra+=(--region "$GHOST_REPL_REGION")
  docker run --rm --network "$net" --user "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
    -v ghostlayer-ghostit_ghostit-data:/data:ro -v "$state":/state \
    -v "$creds":/s3.json:ro -v "$obj/archive.key":/k:ro \
    -v "$root/scripts/archive_replicate.py":/app/archive_replicate.py:ro \
    --entrypoint python3 ghostit-replicator -B /app/archive_replicate.py "${extra[@]}" "$@"
}
main "$@"
