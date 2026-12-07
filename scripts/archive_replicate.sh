#!/usr/bin/env bash
# Replicate closed Parquet hour folders to the object store. Dry run unless --apply (see archive_replicate.py --help).
# usage: scripts/archive_replicate.sh [--apply] [--limit N] [--lock-days N]
main() {
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  obj="${GHOST_OBJSTORE_DIR:-/etc/ghostit/objstore}"; state="${GHOST_REPLICATION_STATE:-/var/lib/ghostit-replication}"
  [ -d "$state" ] || { echo "missing state dir $state"; return 1; }
  docker run --rm --network ghostit-network --user "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
    -v ghostlayer-ghostit_ghostit-data:/data:ro -v "$state":/state \
    -v "$obj/s3.json":/s3.json:ro -v "$obj/archive.key":/k:ro \
    -v "$root/scripts/archive_replicate.py":/app/archive_replicate.py:ro \
    --entrypoint python3 ghostit-replicator -B /app/archive_replicate.py "$@"
}
main "$@"
