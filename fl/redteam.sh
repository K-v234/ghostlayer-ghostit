#!/usr/bin/env bash
# Ghost IT red-team generator: bounded, local-only attack-like behaviour with labelled time ranges.
# Needs no root. Touches nothing outside $OUT. Phases: portscan, forkstorm, fileread, beacon, repeated REPS times.
#   bash redteam.sh [out.json]      env: REPS (default 3), PHASE_S (default 15), GAP_S (default 25)
set -u
OUT=${1:-$HOME/redteam_labels.json}; REPS=${REPS:-3}; PHASE_S=${PHASE_S:-15}; GAP_S=${GAP_S:-25}
now() { date +%s; }
LABELS=()
run_phase() {   # name, function
  local s e; s=$(now); local end=$((s + PHASE_S))
  "$2" "$end"
  e=$(now); LABELS+=("{\"name\":\"$1\",\"start\":$s,\"end\":$e}")
  echo "phase $1: $((e - s))s"
  sleep "$GAP_S"
}
portscan() { local p; while [ "$(now)" -lt "$1" ]; do for p in $(seq 1 200); do (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null; [ "$(now)" -ge "$1" ] && return; done; done; }
forkstorm() { while [ "$(now)" -lt "$1" ]; do for _ in $(seq 1 100); do /bin/true & done; wait; done; }
fileread()  { while [ "$(now)" -lt "$1" ]; do find /usr/lib /usr/share -type f 2>/dev/null | head -4000 | timeout "$PHASE_S" xargs -r -P 4 cat 2>/dev/null >/dev/null; done; }
beacon()    { while [ "$(now)" -lt "$1" ]; do (exec 3<>/dev/tcp/127.0.0.1/1) 2>/dev/null; sleep 0.1; done; }
echo "red-team start: $REPS reps x 4 phases, ${PHASE_S}s each, ${GAP_S}s gaps (about $((REPS * 4 * (PHASE_S + GAP_S) / 60 + 1)) min)"
sleep "$GAP_S"
for _ in $(seq 1 "$REPS"); do
  run_phase portscan portscan; run_phase forkstorm forkstorm; run_phase fileread fileread; run_phase beacon beacon
done
( IFS=,; echo "[${LABELS[*]}]" ) > "$OUT"
echo "labels written: $OUT ($((${#LABELS[@]})) phases)"
