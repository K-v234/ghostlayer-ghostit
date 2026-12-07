#!/usr/bin/env bash
# Parquet archive pruning in a throwaway container: parquet_prune.sh --days N [--apply]
# The data volume is mounted read-only unless --apply is given. A day is deleted only if it is fully replicated (marker state dir).
set -u
here=$(cd "$(dirname "$0")" && pwd)
img=$(docker inspect ghostit-detection --format '{{.Config.Image}}') || exit 1
state="${GHOST_REPLICATION_STATE:-/var/lib/ghostit-replication}"
[ -d "$state" ] || { echo "missing replication state dir $state: refusing to prune"; exit 1; }
mode=ro
for a in "$@"; do [ "$a" = "--apply" ] && mode=rw; done
exec docker run --rm -i --user 0:0 --network none -e PYTHONDONTWRITEBYTECODE=1 \
  -v ghostlayer-ghostit_ghostit-data:/data:$mode -v "$state":/state:ro -v "$here/parquet_prune.py:/prune.py:ro" \
  --entrypoint python3 "$img" -B /prune.py --root /data/parquet --require-replicated /state "$@"
