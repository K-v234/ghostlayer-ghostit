main() {
  cd ~/ghostlayer-ghostit || return 1
  ls /tmp/snn_adv/scan.py > /dev/null || { echo "workloads missing: bash ~/tr/make_workloads.sh"; return 1; }
  export GHOST_RATE_LIMIT_PER_PID=0
  ( while true; do sudo -n true 2>/dev/null; sleep 60; done ) &
  ka=$!
  for w in 0 1000; do
    echo "######## coalescing window ${w} ms ########"
    sudo pkill -x ghost-agent 2>/dev/null; sleep 2
    GHOST_COALESCE_WINDOW_MS=$w bash ~/tr/start_agent3.sh > ~/tr/sc_start_$w.txt 2>&1
    t0=$(date -u +%s)
    python3 /tmp/snn_adv/scan.py 20 & sp=$!
    wait $sp
    echo "scan pid=$sp, waiting 75 s for the pipeline"; sleep 75
    docker exec -i ghostlayer-ghostit-clickhouse-1 clickhouse-client -d ghostit --max_memory_usage=1000000000 --multiquery <<SQL
SELECT type, count() AS rows, sum(coalesced) AS represented, max(coalesced) AS max_n
FROM ghost_events WHERE kind = 'raw' AND pid = $sp AND received_dt >= toDateTime($t0) AND type IN ('connect','tcp_connect')
GROUP BY type ORDER BY type FORMAT PrettyCompactMonoBlock;
SELECT comm, count() AS alerts, min(received_dt) AS first_alert FROM ghost_events
WHERE kind = 'alert' AND received_dt >= toDateTime($t0) AND reasons NOT LIKE '%TELEMETRY_SHED%'
GROUP BY comm ORDER BY comm FORMAT PrettyCompactMonoBlock;
SQL
  done
  kill $ka 2>/dev/null
  sudo pkill -x ghost-agent
}
main
