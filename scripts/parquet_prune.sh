#!/usr/bin/env bash
# Parquet archive pruning in a throwaway container: parquet_prune.sh --days N [--apply]
# The data volume is mounted read-only unless --apply is given.
set -u
here=$(cd "$(dirname "$0")" && pwd)
img=$(docker inspect ghostit-detection --format '{{.Config.Image}}') || exit 1
mode=ro
for a in "$@"; do [ "$a" = "--apply" ] && mode=rw; done
exec docker run --rm -i --user 0:0 --network none -e PYTHONDONTWRITEBYTECODE=1 \
  -v ghostlayer-ghostit_ghostit-data:/data:$mode -v "$here/parquet_prune.py:/prune.py:ro" \
  --entrypoint python3 "$img" -B /prune.py --root /data/parquet "$@"
