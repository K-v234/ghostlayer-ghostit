#!/usr/bin/env bash
# GIE lab capture, Linux: a QUIET BASELINE only. Runs nothing on the machine; it only writes the labelling log (baseline_start .. baseline_end) and waits.
# The platform keeps running as it normally does; that ambient activity is the point. Do NOT log in, run commands or start anything while it waits:
# anything you do in this period is labelled benign too.   baseline_linux.sh HOST_ID [--minutes N]   (default 150; output ~/ghostlab_baseline)
set -euo pipefail
HOST="${1:?usage: baseline_linux.sh HOST_ID [--minutes N]}"; shift || true
MIN=150; [ "${1:-}" = "--minutes" ] && MIN="${2:?}"
OUT="${GHOSTLAB_OUT:-$HOME/ghostlab_baseline}"; OP="${GHOSTLAB_OPERATOR:-${USER:-operator}}"
mkdir -p "$OUT"; LOG="$OUT/capture.jsonl"; : >> "$LOG"
mark() { printf '{"kind":"%s","host":"%s","platform":"linux","operator":"%s","pid":%s,"t":%s}\n' "$1" "$HOST" "$OP" "$$" "$(date +%s.%N)" >> "$LOG"; }
echo "quiet baseline on $HOST for $MIN min, log $LOG. Do not touch this machine until it prints DONE."
mark baseline_start; sleep $((MIN * 60)); mark baseline_end; echo DONE
