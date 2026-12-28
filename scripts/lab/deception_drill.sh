#!/usr/bin/env bash
# Deception drill (lab VM only): how long from a decoy being touched to an alert row in ClickHouse.
# It sends HARMLESS probes at this machine's own canary web endpoints and SSH honeypot, then polls the alert store.
# Each probe creates a real score-100 canary alert for the lab tenant (they will show as incidents: that is the point, and they are lab data).
# Nothing is changed, deleted or restarted. Usage: scripts/lab/deception_drill.sh [rounds=5] [max_wait_s=60]
set -u
ROUNDS="${1:-5}"; MAXW="${2:-60}"
CH="${GHOST_CH_CONTAINER:-ghostlayer-ghostit-clickhouse-1}"
OUT="$HOME/ghostlab_deception"; mkdir -p "$OUT"; LOG="$OUT/drill_$(date +%Y%m%d-%H%M%S).txt"
count() { docker exec "$CH" clickhouse-client --query "SELECT count() FROM ghostit.ghost_events WHERE comm='canary'" 2>/dev/null | tr -d '[:space:]'; }
now() { date +%s.%N; }
probe_http() { curl -s -m 5 -o /dev/null http://127.0.0.1:8080/api/v1/keys; }
probe_ssh() { ssh -p 2222 -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=5 drilluser@127.0.0.1 true >/dev/null 2>&1; }
base=$(count); [ -z "$base" ] && { echo "cannot read the alert store (is $CH running?)"; exit 2; }
echo "deception drill $(date -Is) rounds=$ROUNDS max_wait=${MAXW}s start_count=$base" | tee "$LOG"
lat=()
for i in $(seq 1 "$ROUNDS"); do
  for kind in http ssh; do
    before=$(count); t0=$(now); "probe_$kind"; got=""
    while :; do
      c=$(count); t1=$(now)
      if [ -n "$c" ] && [ "$c" -gt "$before" ]; then got=$(awk -v a="$t1" -v b="$t0" 'BEGIN{printf "%.3f", a-b}'); break; fi
      [ "$(awk -v a="$t1" -v b="$t0" -v m="$MAXW" 'BEGIN{print (a-b>m)?1:0}')" = 1 ] && break
      sleep 0.5
    done
    if [ -n "$got" ]; then printf 'round %s %-4s alert row after %.1f s\n' "$i" "$kind" "$got" | tee -a "$LOG"; lat+=("$got")
    else printf 'round %s %-4s NO alert row within %s s\n' "$i" "$kind" "$MAXW" | tee -a "$LOG"; fi
    sleep 2
  done
done
n=${#lat[@]}; total=$((ROUNDS*2))
echo "probes $total, alerts seen $n, missed $((total-n))" | tee -a "$LOG"
if [ "$n" -gt 0 ]; then printf '%s\n' "${lat[@]}" | sort -n | awk '{a[NR]=$1} END{printf "latency s: min %.1f median %.1f max %.1f\n", a[1], a[int((NR+1)/2)], a[NR]}' | tee -a "$LOG"; fi
echo "end_count=$(count) (a count that rises by more than the probes you sent means other traffic touched the decoys)" | tee -a "$LOG"
echo "log: $LOG"
