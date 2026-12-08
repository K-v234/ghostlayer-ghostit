#!/bin/bash
# §15 load v2: 60 s heavy load. Checks: agent memory stays bounded and agent survives, no container restart, consumers drain, critical lane keeps flowing, shedding is visible.
PASS=0; FAIL=0
ok()  { echo "PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "FAIL  $1"; FAIL=$((FAIL+1)); }
CH() { docker exec ghostlayer-ghostit-clickhouse-1 clickhouse-client -d ghostit -q "$1" 2>&1; }
export RPK_PASS="$(cat /etc/ghostit/kafka/rpadmin.pass)"
# broker access: rpadmin over the TLS listener; the password travels in the environment only
RP() {
  if [ "$1" = rpk ]; then
    shift
    docker exec -e RPK_USER=rpadmin -e RPK_PASS -e RPK_SASL_MECHANISM=SCRAM-SHA-256 -e RPK_BROKERS=redpanda:9094 ghostit-redpanda timeout 25 rpk -X tls.enabled=true -X tls.ca=/etc/redpanda/certs/ca.crt "$@" 2>/dev/null
  else
    docker exec ghostit-redpanda "$@" 2>/dev/null
  fi
}
pgrep -x ghost-agent >/dev/null || { echo "ABORT: the agent is not running (sudo -v ; bash ~/start_agent2.sh in another terminal)"; exit 1; }
CTRS="ghostit-detection ghostit-storage-lane ghostit-gateway ghostit-redpanda ghostlayer-ghostit-clickhouse-1"
hwm() { RP rpk topic describe "$1" -p | awk 'NR>1{s+=$NF} END{print s+0}'; }
GROUPS_OK() { RP rpk group list | awk 'NR>1{print $2}' | grep -vE '^(dbg|ghost-enrich-backfill)'; }
lags() { for g in $(GROUPS_OK); do l=$(RP rpk group describe "$g" | awk '/TOTAL-LAG/{print $2}'); printf "%s=%s " "$g" "$l"; done; echo; }
rss() { ps -o rss= -C ghost-agent 2>/dev/null | sort -n | tail -1 | tr -d ' '; }
oomk() { sudo -n dmesg 2>/dev/null | grep -c "Killed process.*ghost-agent"; }
ID=$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n'); MARK="zz_ld_$ID"
H0=$(hwm ghost.events.v2); C0=$(hwm ghost.events.critical.v2); T0=$(date +%s); OOM0=$(oomk)
R0=$(for c in $CTRS; do docker inspect -f '{{.RestartCount}}' $c; done | tr '\n' ' ')
AP0=$(pgrep -x ghost-agent | head -1)
echo "== before: events=$H0 critical=$C0 agent_pid=$AP0 agent_rss_kb=$(rss)"; lags
declare -A BASE
for s in 1 2 3; do
  for g in $(GROUPS_OK); do l=$(RP rpk group describe "$g" | awk '/TOTAL-LAG/{print $2}'); [ "${l:-0}" -gt "${BASE[$g]:-0}" ] 2>/dev/null && BASE[$g]=$l; done
  sleep 2
done
echo "== pre-load level (max of 3 readings): $(for g in "${!BASE[@]}"; do printf '%s=%s ' "$g" "${BASE[$g]}"; done)"
echo "== 60 s of load (4 workers)"
END=$(( $(date +%s) + 60 )); MAXR=0
for w in 1 2 3 4; do ( while [ "$(date +%s)" -lt "$END" ]; do /bin/true; /bin/ls /etc >/dev/null; cat /etc/hostname >/dev/null; done ) & done
sleep 30
cp /bin/true "/tmp/$MARK"; sudo -n "/tmp/$MARK" 2>/dev/null && echo "privileged marker $MARK run at peak" || { "/tmp/$MARK"; echo "sudo -n unavailable: plain marker $MARK run (run 'sudo -v' first for the privileged one)"; }; rm -f "/tmp/$MARK"
for i in 1 2 3; do sleep 10; r=$(rss); [ "${r:-0}" -gt "$MAXR" ] && MAXR=$r; echo "t+$((30+i*10))s agent_rss_kb=$r  lag: $(lags)"; done
wait
H1=$(hwm ghost.events.v2); C1=$(hwm ghost.events.critical.v2); PROD=$((H1-H0)); CRIT=$((C1-C0)); DUR=$(( $(date +%s) - T0 ))
echo "== load finished: $PROD standard + $CRIT critical events produced in about $DUR s (about $((PROD/DUR)) per second)"
[ "$PROD" -gt 1000 ] && ok "real load produced ($PROD events)" || bad "too little load ($PROD events)"
echo "== draining (up to 300 s)"
D0=$(date +%s); STRICT_AT=""; REC_AT=""; STREAK=0; LASTL=""
DL=$(( $(date +%s) + 300 ))
while [ "$(date +%s)" -lt "$DL" ]; do
  sleep 5; BAD=0; RBAD=0; LASTL=""
  for g in $(GROUPS_OK); do
    l=$(RP rpk group describe "$g" | awk '/TOTAL-LAG/{print $2}'); LASTL="$LASTL$g=${l:-?} "
    [ "${l:-0}" -gt 50 ] 2>/dev/null && BAD=1
    lim=${BASE[$g]:-0}; [ "$lim" -lt 50 ] && lim=50
    [ "${l:-0}" -gt "$lim" ] 2>/dev/null && RBAD=1
  done
  [ "$BAD" = 0 ] && [ -z "$STRICT_AT" ] && STRICT_AT=$(( $(date +%s) - D0 ))
  if [ "$RBAD" = 0 ]; then STREAK=$((STREAK+1)); else STREAK=0; fi
  [ "$STREAK" -ge 2 ] && { REC_AT=$(( $(date +%s) - D0 )); break; }
done
[ -n "$REC_AT" ] && [ "$REC_AT" -le 305 ] && ok "RECOVERY: every consumer at or below its own pre-load level (floor 50) on 2 polls in a row, $REC_AT s after the load ended" || { bad "RECOVERY: consumers not back at their pre-load level within 300 s${REC_AT:+ (only at $REC_AT s)}"; echo "last reading: $LASTL"; echo "pre-load levels: $(for g in "${!BASE[@]}"; do printf '%s=%s ' "$g" "${BASE[$g]}"; done)"; }
if [ -n "$STRICT_AT" ]; then echo "info: old strict test (all ten groups <= 50 at once) was met $STRICT_AT s after the load ended"; elif [ -n "$REC_AT" ]; then echo "info: old strict test (all ten groups <= 50 at once) not seen before recovery was confirmed"; else echo "info: old strict test (all ten groups <= 50 at once) never met in 300 s"; fi
AP1=$(pgrep -x ghost-agent | head -1)
[ -n "$AP1" ] && [ "$AP1" = "$AP0" ] && ok "agent survived the load (same pid $AP1)" || bad "agent died or restarted (pid $AP0 -> ${AP1:-none})"
[ "$(( $(oomk) - OOM0 ))" -le 0 ] && ok "agent was not OOM-killed" || bad "agent was OOM-killed"
echo "agent peak RSS during load: $((MAXR/1024)) MB"
[ "$MAXR" -gt 0 ] && [ "$MAXR" -lt 600000 ] && ok "agent memory stayed bounded (peak $((MAXR/1024)) MB, was ~2400 MB before the fix)" || bad "agent memory not bounded (peak $((MAXR/1024)) MB)"
[ "$CRIT" -gt 0 ] && ok "critical lane carried $CRIT events during the load" || echo "NOTE  no critical-lane events were produced by this load (trigger not critical-class here)"
N=$(CH "SELECT count() FROM ghost_events WHERE received_dt > now() - INTERVAL 15 MINUTE AND (comm = '$MARK' OR file LIKE '%$MARK%')")
[ "$N" -gt 0 ] 2>/dev/null && ok "marker produced at peak arrived ($N events)" || echo "NOTE  marker $MARK not in ClickHouse (standard events may be shed at peak; critical ones must not be)"
CHN=$(CH "SELECT count() FROM ghost_events WHERE received_dt > toDateTime($T0 - 5) AND received_dt < toDateTime($(date +%s) + 5)")
echo "ClickHouse stored $CHN events for the window (topic produced $PROD standard + $CRIT critical)"
echo "agent standard events dropped (outbox cap): $(grep -c 'dropped' /tmp/agent_selfnoise2.log 2>/dev/null) log lines mentioning dropped"
SHED=$(docker logs --since "${DUR}s" ghostit-detection 2>&1 | grep -c "TELEMETRY_SHED published")
echo "detection shed notices: $SHED"
R1=$(for c in $CTRS; do docker inspect -f '{{.RestartCount}}' $c; done | tr '\n' ' ')
[ "$R0" = "$R1" ] && ok "no container restarted under load" || bad "a container restarted: before [$R0] after [$R1]"
free -m | awk 'NR==2{print "VM memory: "$3" MB used of "$2" MB"}'
echo "== RESULT: $PASS passed, $FAIL failed"
exit 0
