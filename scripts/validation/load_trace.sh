main() {
  LOG=/tmp/agent_selfnoise2.log
  PF=/etc/ghostit/kafka/rpadmin.pass
  RPK_PASS="$(cat $PF 2>/dev/null || sudo -n cat $PF 2>/dev/null)"
  [ -z "$RPK_PASS" ] && { echo "ABORT: cannot read broker credential"; return 1; }
  export RPK_PASS
  RP() { docker exec -e RPK_USER=rpadmin -e RPK_PASS -e RPK_SASL_MECHANISM=SCRAM-SHA-256 -e RPK_BROKERS=redpanda:9094 ghostit-redpanda timeout 25 rpk -X tls.enabled=true -X tls.ca=/etc/redpanda/certs/ca.crt "$@" 2>/dev/null; }
  last=$(grep -E '^\{"timestamp"' $LOG | tail -n 1 | sed -E 's/^\{"timestamp":"([^"]+)".*/\1/')
  age=$(( $(date -u +%s) - $(date -u -d "$last" +%s 2>/dev/null || echo 0) ))
  [ "$age" -gt 120 ] && { echo "ABORT: agent log stale (${age}s)"; return 1; }
  hw() { RP topic describe "$1" -p | awk 'NR==1{for(i=1;i<=NF;i++) if($i=="HIGH-WATERMARK") c=i; next} {s+=$c} END{print s+0}'; }
  bash ~/tr/load_test.sh > /tmp/lt_run.txt 2>&1 &
  LT=$!
  t0=$(date +%s); prev=$(( $(hw ghost.events.v2) + $(hw ghost.events.critical.v2) )); pt=$t0
  while kill -0 $LT 2>/dev/null; do
    line=""
    for g in $(RP group list | awk 'NR>1{print $2}' | grep -vE '^(dbg|ghost-enrich-backfill)'); do
      l=$(RP group describe "$g" | awk '/TOTAL-LAG/{print $2}'); line="$line ${g#ghost-v1-}=${l:-?}"
    done
    cur=$(( $(hw ghost.events.v2) + $(hw ghost.events.critical.v2) )); nt=$(date +%s)
    rate=$(( (cur - prev) / (nt - pt) )); prev=$cur; pt=$nt
    echo "t+$((nt-t0))s produce=${rate}/s lag:$line"
    sleep 3
  done
  echo "== load_test result =="
  grep -E 'pre-load|load finished|PASS|FAIL|RESULT|last reading|info:' /tmp/lt_run.txt
}
main
