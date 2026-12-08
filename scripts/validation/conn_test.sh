main() {
  pgrep -x ghost-agent >/dev/null || { echo "agent not running: start it first (sudo -v && bash ~/tr/start_agent3.sh)"; return 1; }
  cat > /tmp/ct_ctrl.py <<'PY'
import socket, time, os
print("pid", os.getpid(), flush=True)
end = time.time() + 15
while time.time() < end:
    s = socket.socket(); s.settimeout(0.01)
    try: s.connect(("127.0.0.1", 59999))
    except Exception: pass
    s.close(); time.sleep(0.02)
PY
  cat > /tmp/ct_adv.py <<'PY'
import socket, time, os
print("pid", os.getpid(), flush=True)
end = time.time() + 15
while time.time() < end:
    s = socket.socket(); s.settimeout(0.01)
    try: s.connect(("192.0.2.1", 4444))
    except Exception: pass
    s.close(); time.sleep(0.02)
PY
  t0=$(date -u +%s)
  echo "control:"; python3 /tmp/ct_ctrl.py | tee /tmp/ct_ctrl.pid
  sleep 30
  t1=$(date -u +%s)
  echo "adversarial:"; python3 /tmp/ct_adv.py | tee /tmp/ct_adv.pid
  echo "waiting 60 s for the pipeline"; sleep 60
  cp_=$(awk '{print $2}' /tmp/ct_ctrl.pid); ap=$(awk '{print $2}' /tmp/ct_adv.pid)
  docker exec -i ghostlayer-ghostit-clickhouse-1 clickhouse-client -d ghostit --max_memory_usage=1000000000 --multiquery <<SQL
SELECT pid, type, count() AS rows, sum(coalesced) AS represented, max(coalesced) AS max_n
FROM ghost_events WHERE received_dt >= toDateTime($t0) AND kind='raw' AND pid IN ($cp_, $ap) AND type IN ('connect','tcp_connect')
GROUP BY pid, type ORDER BY pid, type FORMAT PrettyCompactMonoBlock;
SELECT received_dt, comm, substring(file,1,100) AS what FROM ghost_events
WHERE received_dt >= toDateTime($t0) AND kind='alert' AND reasons NOT LIKE '%TELEMETRY_SHED%'
ORDER BY received_dt FORMAT PrettyCompactMonoBlock;
SQL
  echo "control pid=$cp_ adversarial pid=$ap (control window $t0..$t1, adversarial from $t1)"
  rm -f /tmp/ct_ctrl.py /tmp/ct_adv.py /tmp/ct_ctrl.pid /tmp/ct_adv.pid
}
main
