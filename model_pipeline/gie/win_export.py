"""Exports one Windows host's events from the platform's ClickHouse by EVENT time (not receive time) for the period a capture log covers, then checks the export.
  python3 -m model_pipeline.gie.win_export --host win-test-01 --capture ~/ghostlab_dev/capture.jsonl --out ~/ghostlab_dev/events.jsonl
Why event time: the Windows agent stores events while the platform is unreachable and delivers them in one burst; placed by receive time they pile into one window (runbook 3b).
The check warns about half-hours with (almost) no events, events outside the period, and an empty export. Read-only: it only runs SELECT through `docker exec` (no shell)."""
import argparse
import collections
import json
import re
import subprocess
import sys

CONTAINER = "ghostlayer-ghostit-clickhouse-1"
COLS = "intDiv(ts,1000000000) AS wall,ts,type,comm,args,file,daddr,pid,ppid,machine_id,event_uuid,coalesced"
MARKS = ("baseline_start", "baseline_end", "run_start", "run_end")


def capture_range(paths, pad=60):
    ts = []
    for p in paths:
        with open(p) as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                r = json.loads(line)
                t = r.get("t")
                if r.get("kind") in MARKS and isinstance(t, (int, float)) and not isinstance(t, bool):
                    ts.append(float(t))
    if not ts:
        raise ValueError("no capture marks (baseline_start/run_start ...) in %s" % ", ".join(paths))
    return int(min(ts)) - pad, int(max(ts)) + pad


def query(host, start, end):
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", host or ""):
        raise ValueError("host name %r has characters that are not allowed" % host)
    if not (start < end):
        raise ValueError("empty period")
    return "SELECT %s FROM ghostit.ghost_events WHERE machine_id='%s' AND intDiv(ts,1000000000) BETWEEN %d AND %d ORDER BY wall FORMAT JSONEachRow" % (COLS, host, start, end)


def check_export(path, start, end, bin_s=1800, min_ratio=0.1):
    """-> {events, first, last, outside, quiet_bins, bins, problems}. A quiet bin has under min_ratio of the median events of the bins (a gap in delivery or a sleeping PC)."""
    walls = []
    with open(path) as f:
        for line in f:
            line = line.strip()
            if line:
                w = json.loads(line).get("wall")
                if isinstance(w, str) and w.isdigit():
                    w = int(w)
                if isinstance(w, (int, float)):
                    walls.append(int(w))
    res = {"events": len(walls), "first": None, "last": None, "outside": 0, "quiet_bins": [], "bins": 0, "problems": []}
    if not walls:
        res["problems"].append("the export is empty: no events for this host in the period")
        return res
    res["first"], res["last"] = min(walls), max(walls)
    res["outside"] = sum(1 for w in walls if w < start or w > end)
    if res["outside"]:
        res["problems"].append("%d events lie outside the period" % res["outside"])
    n_bins = max(1, (end - start) // bin_s)
    cnt = collections.Counter(min(n_bins - 1, max(0, (w - start) // bin_s)) for w in walls)
    res["bins"] = n_bins
    if n_bins >= 3:
        med = sorted(cnt.get(i, 0) for i in range(n_bins))[n_bins // 2]
        quiet = [i for i in range(n_bins) if cnt.get(i, 0) <= med * min_ratio]
        res["quiet_bins"] = [start + i * bin_s for i in quiet]
        if quiet and med > 0:
            res["problems"].append("%d of %d half-hours hold almost no events (median %d): a delivery gap or a sleeping PC; look before using this period" % (len(quiet), n_bins, med))
    return res


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--host", required=True)
    p.add_argument("--capture", action="append", required=True, help="capture.jsonl or baseline log; may be repeated (the period is the span of all marks, +-60 s)")
    p.add_argument("--out", required=True)
    p.add_argument("--dry-run", action="store_true", help="print the query and stop")
    p.add_argument("--strict", action="store_true", help="exit 1 when the check finds a problem")
    a = p.parse_args(argv)
    try:
        start, end = capture_range(a.capture)
        q = query(a.host, start, end)
    except (ValueError, OSError, json.JSONDecodeError) as ex:
        sys.exit("refused: %s" % ex)
    print("period %d..%d (%.1f h)" % (start, end, (end - start) / 3600.0))
    if a.dry_run:
        print(q)
        return 0
    with open(a.out, "wb") as f:
        r = subprocess.run(["docker", "exec", CONTAINER, "clickhouse-client", "--query", q], stdout=f)
    if r.returncode:
        sys.exit("export failed (docker exec exit %d)" % r.returncode)
    res = check_export(a.out, start, end)
    print("events %d, first %s, last %s, half-hours %d" % (res["events"], res["first"], res["last"], res["bins"]))
    for x in res["problems"]:
        print("WARNING:", x)
    if not res["problems"]:
        print("check: ok")
    return 1 if (a.strict and res["problems"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
