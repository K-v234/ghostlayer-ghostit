main() {
  LAB=$HOME/tr/exfil_lab; RV=$HOME/tr/exfil_runs.jsonl; : > "$RV"
  rm -rf "$LAB"; mkdir -p "$LAB/finance" "$LAB/hr" "$LAB/ordinary"
  for f in finance/ledger.txt hr/salaries.txt passwords.txt credentials.json .env id_rsa customer_list.csv dump.sql; do
    head -c 4096 /dev/urandom | base64 > "$LAB/$f"; done
  for i in 1 2 3 4 5 6 7 8; do head -c 4096 /dev/urandom | base64 > "$LAB/ordinary/notes_$i.txt"; done
  cat > "$LAB/work.py" <<'PY'
import sys, time, glob, os
lab = sys.argv[1]; mode = sys.argv[2]
sens = ["finance/ledger.txt", "hr/salaries.txt", "passwords.txt", "credentials.json", ".env", "id_rsa", "customer_list.csv", "dump.sql"]
if mode == "ordinary": paths = sorted(glob.glob(os.path.join(lab, "ordinary", "*.txt")))
elif mode == "three": paths = [os.path.join(lab, p) for p in sens[:3]]
else: paths = [os.path.join(lab, p) for p in sens]
for _ in range(3):
    for p in paths:
        with open(p) as f: f.read()
        time.sleep(0.4)
PY
  # work.py lives in the lab but is NOT counted as sensitive (path has no marker)
  pgrep -x ghost-agent >/dev/null || { bash ~/start_agent2.sh 2>&1 | tail -2 | cut -c1-160; }
  pgrep -x ghost-agent >/dev/null || { echo "agent did not start"; return 1; }
  echo "warm-up 45 s"; sleep 45
  run() { local name=$1 kind=$2 mode=$3 gap=$4 s e; s=$(date +%s); timeout 60 python3 "$LAB/work.py" "$LAB" "$mode" >/dev/null 2>&1; e=$(date +%s)
    echo "{\"name\":\"$name\",\"kind\":\"$kind\",\"start\":$s,\"end\":$e}" >> "$RV"; echo "$(date +%T) $name ($kind, $mode) $((e-s)) s"; sleep "$gap"; }
  run ben_ordinary  benign      ordinary 60
  run ben_three     benign      three    60
  run adv_sens1     adversarial all      100
  run adv_sens2     adversarial all      60
  run ben_ordinary2 benign      ordinary 5
  echo "waiting 45 s for the pipeline to catch up"; sleep 45
  CH() { docker exec ghostlayer-ghostit-clickhouse-1 clickhouse-client -d ghostit --max_memory_usage=1000000000 -q "$1" 2>&1 | head -1; }
  PASS=0; FAIL=0
  printf "%-14s %-12s %10s %10s\n" run kind "C20 alerts" "all alerts"
  while read name kind s e; do
    h=$(CH "SELECT count() FROM ghost_events WHERE received_dt >= toDateTime($s - 10) AND received_dt <= toDateTime($e + 40) AND kind='alert' AND reasons LIKE '%C20%'")
    a=$(CH "SELECT count() FROM ghost_events WHERE received_dt >= toDateTime($s - 10) AND received_dt <= toDateTime($e + 40) AND kind='alert'")
    printf "%-14s %-12s %10s %10s\n" "$name" "$kind" "$h" "$a"
    case "$name" in adv_*) [ "${h:-0}" -ge 1 ] 2>/dev/null && PASS=$((PASS+1)) || FAIL=$((FAIL+1));; ben_*) [ "${h:-0}" = "0" ] && PASS=$((PASS+1)) || FAIL=$((FAIL+1));; esac
  done < <(python3 -c "
import json, os
for l in open(os.path.expanduser('~/tr/exfil_runs.jsonl')):
    r = json.loads(l); print(r['name'], r['kind'], r['start'], r['end'])")
  echo "verdict: $PASS as expected, $FAIL not as expected (adv_sens2 missing while adv_sens1 hit would point at the cooldown)"
  S1=$(python3 -c "import json,os;print([json.loads(l)['start'] for l in open(os.path.expanduser('~/tr/exfil_runs.jsonl')) if 'adv_sens1' in l][0])")
  echo "--- first C20 alert text (adv_sens1 window) ---"
  CH "SELECT substring(reasons,1,260) FROM ghost_events WHERE received_dt >= toDateTime($S1 - 10) AND received_dt <= toDateTime($S1 + 100) AND kind='alert' AND reasons LIKE '%C20%' LIMIT 1"
  rm -rf "$LAB"; echo "lab removed"
}
main
