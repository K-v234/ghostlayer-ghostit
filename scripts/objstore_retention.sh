#!/usr/bin/env bash
# Delete expired objects from the object-store copy of the archive (see db/objstore_retention.py). Dry run unless --apply.
# usage: scripts/objstore_retention.sh [--apply] [--force]     periods: GHOST_RETENTION_RAW_DAYS (90), GHOST_RETENTION_ALERT_DAYS (365)
# With --apply it also writes /etc/ghostit/metrics/objstore_retention.prom (when that directory is writable: the root timer).
write_metrics() {
  mdir="${GHOST_METRICS_DIR:-/etc/ghostit/metrics}"
  if ! { [ -d "$mdir" ] && [ -w "$mdir" ]; }; then echo "metrics: $mdir is not writable, not written" >&2; return 0; fi
  tmp=$(mktemp "$mdir/.objstore_retention.XXXXXX") || return 0
  {
    echo "# HELP ghostit_objstore_retention_last_run_ok 1 if the last object-store retention run finished without errors"
    echo "# TYPE ghostit_objstore_retention_last_run_ok gauge"
    echo "ghostit_objstore_retention_last_run_ok $1"
    echo "ghostit_objstore_retention_check_timestamp_seconds $(date +%s)"
    echo "ghostit_objstore_retention_deleted_last_run $2"
    echo "ghostit_objstore_retention_locked_last_run $3"
  } > "$tmp"
  chmod 644 "$tmp"; mv -f "$tmp" "$mdir/objstore_retention.prom"
}
main() {
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  obj="${GHOST_OBJSTORE_DIR:-/etc/ghostit/objstore}"; net="${GHOST_REPL_NETWORK:-ghostit-network}"
  apply=0; for a in "$@"; do [ "$a" = --apply ] && apply=1; done
  out=$(docker run --rm --network "$net" --user "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
    -e GHOST_RETENTION_RAW_DAYS -e GHOST_RETENTION_ALERT_DAYS \
    -v "$obj/s3.json":/s3.json:ro \
    -v "$root/db/objstore_erase.py":/app/objstore_erase.py:ro -v "$root/db/objstore_retention.py":/app/objstore_retention.py:ro \
    --entrypoint python3 ghostit-replicator -B /app/objstore_retention.py --creds /s3.json "$@" </dev/null)
  rc=$?
  printf '%s\n' "$out"
  if [ "$apply" = 1 ]; then
    last=$(printf '%s\n' "$out" | tail -1)
    ok=0; [ "$rc" = 0 ] && printf '%s' "$last" | grep -q '"status": "done"' && ok=1
    del=$(printf '%s' "$last" | grep -o '"deleted": [0-9]*' | grep -o '[0-9]*$'); lck=$(printf '%s' "$last" | grep -o '"locked": [0-9]*' | grep -o '[0-9]*$')
    write_metrics "$ok" "${del:-0}" "${lck:-0}"
  fi
  return $rc
}
main "$@"
