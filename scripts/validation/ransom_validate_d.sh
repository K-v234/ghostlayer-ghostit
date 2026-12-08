main() {
  WD=/tmp/snn_adv; RV=$HOME/tr/rv; mkdir -p $RV; : > $RV/runs.jsonl
  for f in ransom.py cpu.py find.sh tar.sh net.sh recon.sh; do [ -f $WD/$f ] || { echo "missing $WD/$f"; return 1; }; done
  sudo -n true 2>/dev/null || { echo "run sudo -v first"; return 1; }
  bash ~/tr/start_agent3.sh 2>&1 | tail -2 | cut -c1-160
  pgrep -x ghost-agent >/dev/null || { echo "agent did not start"; return 1; }
  echo "warm-up 45 s"; sleep 45
  FROM=$(date +%s)
  run() {  # name kind cmd...
    local name=$1 kind=$2; shift 2; local s e p k
    s=$(date +%s); "$@" >/dev/null 2>&1 & p=$!
    ( sleep 60; kill $p 2>/dev/null ) >/dev/null 2>&1 & k=$!
    wait $p 2>/dev/null; kill $k 2>/dev/null; e=$(date +%s)
    find "$WD/vault" -mindepth 1 -delete 2>/dev/null
    echo "{\"name\":\"$name\",\"kind\":\"$kind\",\"pid\":$p,\"start\":$s,\"end\":$e}" >> $RV/runs.jsonl
    echo "$(date +%T) done $name ($kind) pid=$p ran $((e-s)) s"; sleep 60
  }
  run ben_cpu     benign      python3 $WD/cpu.py 25
  run adv_ransom1 adversarial python3 $WD/ransom.py 25
  run ben_find    benign      bash $WD/find.sh 25
  run ben_tar     benign      bash $WD/tar.sh 25
  run ben_net     benign      bash $WD/net.sh 25
  run adv_ransom2 adversarial python3 $WD/ransom.py 15
  run adv_recon   adversarial bash $WD/recon.sh 25
  echo "waiting 150 s for the pipeline and detector to catch up"; sleep 150
  TO=$(date +%s)
  docker exec ghostlayer-ghostit-clickhouse-1 clickhouse-client -d ghostit --max_memory_usage=1000000000 -q "SELECT pid, toUnixTimestamp(received_dt), substring(reasons,1,110) FROM ghost_events WHERE received_dt >= toDateTime($FROM - 30) AND received_dt <= toDateTime($TO + 30) AND kind='alert' AND reasons LIKE '%C15_EVT_RANSOMWARE%' ORDER BY received_dt FORMAT TSV" > $RV/c15.tsv 2>&1
  python3 - "$RV/runs.jsonl" "$RV/c15.tsv" <<'PY'
import json, sys
runs = [json.loads(l) for l in open(sys.argv[1])]
rows = []
for l in open(sys.argv[2]):
    p = l.rstrip("\n").split("\t")
    if len(p) >= 3 and p[0].isdigit(): rows.append((int(p[0]), int(p[1]), p[2]))
    elif l.strip(): print("query output:", l.strip()[:200])
adv = {r["pid"]: r for r in runs if r["kind"] == "adversarial"}
print("%-12s %-12s %8s %12s %s" % ("run", "kind", "pid", "C15 by pid", "first alert lag after end"))
ok = 0
for r in runs:
    mine = [x for x in rows if x[0] == r["pid"]]
    lag = (min(x[1] for x in mine) - r["end"]) if mine else None
    print("%-12s %-12s %8d %12d %s" % (r["name"], r["kind"], r["pid"], len(mine), lag if lag is not None else "-"))
    if r["kind"] == "adversarial" and mine: ok += 1
other = [x for x in rows if x[0] not in adv]
print("C15 alerts from pids that are NOT a ransom run:", len(other))
for x in other: print("  pid", x[0], "t=", x[1], x[2])
nadv = len(adv)
print("RESULT: ransom runs detected %d/%d; benign-side C15 alerts %d (must be 0)" % (ok, nadv, len(other)))
PY
}
main
