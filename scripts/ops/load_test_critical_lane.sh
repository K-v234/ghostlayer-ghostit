#!/usr/bin/env bash
# Live load test of the agent's critical lane. Run on the platform host, as the normal user (it uses sudo only to read the agent journal):
#   bash scripts/ops/load_test_critical_lane.sh            # 60 s of load, 300 marked execs
#   GHOST_LT_SECONDS=120 GHOST_LT_EXECS=600 bash scripts/ops/load_test_critical_lane.sh
#
# What it does: while two processes open and read many files (this fills the agent's STANDARD channel), it executes a uniquely named
# copy of /bin/true N times (exec events travel the CRITICAL lane). It then waits for delivery and counts the distinct exec
# events that reached ClickHouse. PASS means every marked exec arrived. It also prints how many standard events the agent reports
# as dropped, and any kernel ring buffer overflow, in the same window. Standard drops are allowed (they are counted, not hidden);
# a missing critical event is the failure this test exists to find.
#
# Safe: it only reads files, copies /bin/true into a temp directory and removes it afterwards. It changes nothing on the system.
set -u
SECONDS_LOAD=${GHOST_LT_SECONDS:-60}
EXECS=${GHOST_LT_EXECS:-300}
SETTLE=${GHOST_LT_SETTLE:-90}
WORKERS=${GHOST_LT_WORKERS:-2}
REPO=${GHOST_REPO:-$(cd "$(dirname "$0")/../.." 2>/dev/null && pwd)}
[ -f "$REPO/.env" ] || REPO="$HOME/ghostlayer-ghostit"   # copied out of the repo: use the usual checkout
TMP=$(mktemp -d /tmp/ghostload.XXXXXX)
MARK="$TMP/ghostload_marker"
cp /bin/true "$MARK" || { echo "cannot copy /bin/true"; exit 2; }
cleanup() { kill ${LOADPIDS:-} 2>/dev/null; rm -rf "$TMP"; }
trap cleanup EXIT

[ -f "$REPO/.env" ] || { echo "no .env in $REPO"; exit 2; }
PW=$(grep -m1 '^GHOST_CH_PASSWORD=' "$REPO/.env" | cut -d= -f2-)
[ -n "$PW" ] || { echo "GHOST_CH_PASSWORD not found in .env"; exit 2; }
ch() { docker exec -e CLICKHOUSE_PASSWORD="$PW" ghostlayer-ghostit-clickhouse-1 clickhouse-client -u ghostit -d ghostit --max_memory_usage=1000000000 -q "$1" </dev/null; }

systemctl is-active --quiet ghostit-agent || { echo "ghostit-agent is not active; nothing to test"; exit 2; }
START_EPOCH=$(date +%s)
START_HUMAN=$(date '+%Y-%m-%d %H:%M:%S')
echo "start $START_HUMAN: ${WORKERS} load workers for ${SECONDS_LOAD}s, ${EXECS} marked execs"

# Standard-channel load: open and read many small files, as fast as possible, until the deadline.
LOADPIDS=""
for _ in $(seq 1 "$WORKERS"); do
  python3 - "$SECONDS_LOAD" <<'PY' &
import os, sys, time
end = time.time() + float(sys.argv[1])
paths = []
for root in ("/usr/lib", "/usr/share", "/etc"):
    for d, _, fs in os.walk(root):
        for f in fs:
            paths.append(os.path.join(d, f))
            if len(paths) >= 20000:
                break
        if len(paths) >= 20000:
            break
n = 0
while time.time() < end:
    for p in paths:
        try:
            with open(p, "rb") as fh:
                fh.read(64)
        except OSError:
            pass
        n += 1
        if time.time() >= end:
            break
PY
  LOADPIDS="$LOADPIDS $!"
done

# Marked critical events, spread across the load window.
GAP=$(python3 -c "print(max(0.0, ($SECONDS_LOAD - 5) / $EXECS))")
for i in $(seq 1 "$EXECS"); do
  "$MARK" "$i"
  sleep "$GAP"
done
wait $LOADPIDS 2>/dev/null
END_EPOCH=$(date +%s)
echo "load finished after $((END_EPOCH - START_EPOCH))s; waiting ${SETTLE}s for delivery"
sleep "$SETTLE"

GOT=$(ch "select uniqExact(pid) from ghost_events where received_dt >= toDateTime($START_EPOCH - 5, 'UTC') and type = 'exec' and (file like '%ghostload_marker%' or comm like 'ghostload_mark%')")
ROWS=$(ch "select count() from ghost_events where received_dt >= toDateTime($START_EPOCH - 5, 'UTC') and type = 'exec' and (file like '%ghostload_marker%' or comm like 'ghostload_mark%')")
STD=$(ch "select count() from ghost_events where received_dt >= toDateTime($START_EPOCH - 5, 'UTC') and received_dt <= toDateTime($END_EPOCH + $SETTLE, 'UTC') and type = 'open'")
echo
echo "marked execs sent:                 $EXECS"
echo "distinct exec events in ClickHouse: ${GOT:-?}   (rows: ${ROWS:-?})"
echo "open events stored in the window:   ${STD:-?}"
echo
echo "agent lines in the window (drops, overflow, waits):"
sudo journalctl -u ghostit-agent --since "@$START_EPOCH" --no-pager 2>/dev/null \
  | grep -iE "dropped|overflow|lost|critical.*wait|channel full" | cut -c1-220 | tail -8
echo "(end of agent lines)"
echo
if [ "${GOT:-0}" = "$EXECS" ]; then
  echo "RESULT: PASS - every marked critical event arrived ($GOT of $EXECS)"
else
  echo "RESULT: FAIL - $GOT of $EXECS marked critical events arrived. Paste this output; do not tune anything until it is read."
  exit 1
fi
