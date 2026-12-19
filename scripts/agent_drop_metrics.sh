#!/usr/bin/env bash
# Turns the last 5 minutes of the agent journal into metrics for the exporter (/etc/ghostit/metrics/agent_drops.prom):
# standard events dropped because the agent channel was full (true loss, only logged by the agent), events passed and dropped by the
# per-process rate limiter (dropped ones are kept as counted summary events), protected-type drops, and the ratio channel-full drops / passed.
# Run by the ghostit-agent-drops timer (root, every minute).
set -u -o pipefail
PD=${PROM_DIR:-/etc/ghostit/metrics}; WIN=${DROP_WINDOW:-5min}
umask 022
out=$(journalctl -u ghostit-agent --since "-$WIN" --no-pager -o cat 2>/dev/null | python3 -c '
import sys, json, time
c = p = d = pr = 0
for l in sys.stdin:
    try: r = json.loads(l)
    except Exception: continue
    f = r.get("fields", {}); m = str(f.get("message", ""))
    if m.startswith("standard channel full"): c += int(f.get("since_last_report", 0))
    elif m.startswith("per-process rate limit"):
        p += int(f.get("passed", 0)); d += int(f.get("dropped", 0)); pr += int(f.get("dropped_protected", 0))
ratio = (c / p) if p > 0 else 0.0
def g(n, h, v): return "# HELP %s %s\n# TYPE %s gauge\n%s %s\n" % (n, h, n, n, v)
sys.stdout.write(g("ghostit_agent_standard_channel_drops_5m", "Standard events dropped inside the agent because its channel was full, last 5 minutes", c))
sys.stdout.write(g("ghostit_agent_ratelimit_passed_5m", "Events passed by the agent per-process rate limiter, last 5 minutes", p))
sys.stdout.write(g("ghostit_agent_ratelimit_dropped_5m", "Events collapsed into counted summaries by the rate limiter, last 5 minutes", d))
sys.stdout.write(g("ghostit_agent_ratelimit_protected_dropped_5m", "Protected-type (write, rename, unlink) events dropped by the rate limiter, last 5 minutes", pr))
sys.stdout.write(g("ghostit_agent_standard_drop_ratio_5m", "Channel-full drops divided by events passed by the rate limiter, last 5 minutes", "%.4f" % ratio))
sys.stdout.write(g("ghostit_agent_drops_check_timestamp_seconds", "Unix time of the last agent drop metrics run", int(time.time())))
')
rc=$?
[ "$rc" = 0 ] && [ -n "$out" ] || { echo "journal read failed (rc $rc)"; exit 1; }
if [ -d "$PD" ] && [ -w "$PD" ]; then printf '%s\n' "$out" > "$PD/agent_drops.prom.tmp" && mv -f "$PD/agent_drops.prom.tmp" "$PD/agent_drops.prom"; fi
printf '%s\n' "$out" | grep -v '^#'
