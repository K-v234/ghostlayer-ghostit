main() {
  set -u; cd ~/ghostlayer-ghostit || return 1
  rec=$(docker exec ghostlayer-ghostit-postgres-1 psql -U ghostit -d ghostit -At -c "select count(*) from gcrf_recoveries where started_at > now() - interval '61 minutes'")
  can=$(docker exec -i ghostlayer-ghostit-clickhouse-1 clickhouse-client -d ghostit --max_memory_usage=1000000000 -q "SELECT count() FROM ghost_events WHERE received_dt >= now() - INTERVAL 31 MINUTE AND type = 'canary_hit'" </dev/null 2>&1 | head -n 1)
  ep=$(docker exec ghostlayer-ghostit-postgres-1 psql -U ghostit -d ghostit -At -c "select count(*) from endpoints where status <> 'active'" </dev/null 2>/dev/null)
  echo "recoveries in the last 61 min: $rec | canary hits in the last 31 min: $can | endpoints not active: ${ep:-?} | now $(date +%T)"
  [ "$rec" = 0 ] && [ "$can" = 0 ] && [ "$ep" = 0 ] || { echo "NOT CLEAN YET: wait and run this again (nothing was changed)"; return 1; }
  sudo -v || return 1
  ( while true; do sudo -n -v 2>/dev/null; sleep 60; done ) & KEEP=$!
  restore() { sudo pkill -x ghost-agent; sleep 3; sudo systemctl start ghostit-agent.service; sleep 5; sudo systemctl start ghostit-soak.service; sleep 3; echo "services restored: agent $(systemctl is-active ghostit-agent.service), soak $(systemctl is-active ghostit-soak.service)"; }
  sudo systemctl stop ghostit-soak.service; sudo systemctl stop ghostit-agent.service; sleep 3
  trap 'restore; kill $KEEP 2>/dev/null' RETURN
  echo "=== drill 4 start $(date +%T)"
  bash ~/tr/redo/drill4.sh > ~/tr/redo/drill4c_out.txt 2>&1; echo "drill 4 exit $? at $(date +%T)"
  grep -E '^(PASS|FAIL|== RESULT|committed endpoint|restart_collector|autonomy now)' ~/tr/redo/drill4c_out.txt | cut -c1-190
  grep -i -E 'denied|budget|cooldown|isolated|committed' ~/tr/redo/gcrf_log_drill4.txt | cut -c1-200 | head -n 8
}
main
