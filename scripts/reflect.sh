#!/usr/bin/env bash
# Reflection cycle: runs `python -m gcrf.reflect` inside the gcrf container (READ-ONLY: it reads verdicts and incidents, changes nothing) and writes
#   $OUT_DIR/reflect.prom   metrics for the exporter text file reader (ghostit_reflect_*; heartbeat ghostit_reflect_last_run_timestamp_seconds)
#   $OUT_DIR/reflect.txt    the readable report
# Opt-in: does nothing unless /etc/ghostit/reflect.env exists. That file may hold the owner's retrain numbers (periods, not secrets):
#   GCRF_RETRAIN_MIN_GAP_DAYS=7  GCRF_RETRAIN_SCHEDULE_DAYS=30  GCRF_RETRAIN_MIN_NEW_REVIEWED=50  GCRF_REFLECT_POLICY=/path/inside/container/policy.json
# Meant for scripts/systemd/ghostit-reflect.timer.
set -eu
envfile="${GHOST_REFLECT_ENV:-/etc/ghostit/reflect.env}"
OUT_DIR="${REFLECT_OUT_DIR:-/etc/ghostit/metrics}"
[ -f "$envfile" ] || { echo "reflection is off: $envfile does not exist"; exit 0; }
c=$(docker ps --filter "label=com.docker.compose.service=gcrf" --format '{{.Names}}' | head -1)
[ -n "$c" ] || { echo "the gcrf container is not running"; exit 1; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
docker exec --env-file "$envfile" "$c" python -m gcrf.reflect --prom > "$tmp/reflect.prom"
docker exec --env-file "$envfile" "$c" python -m gcrf.reflect > "$tmp/reflect.txt"
mkdir -p "$OUT_DIR"
install -m 0644 "$tmp/reflect.txt" "$OUT_DIR/reflect.txt.new" && mv "$OUT_DIR/reflect.txt.new" "$OUT_DIR/reflect.txt"
install -m 0644 "$tmp/reflect.prom" "$OUT_DIR/reflect.prom.new" && mv "$OUT_DIR/reflect.prom.new" "$OUT_DIR/reflect.prom"
