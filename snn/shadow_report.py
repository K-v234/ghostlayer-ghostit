"""Summarise the SNN shadow log (what the model said next to what the live detector said). Read-only.
  python3 -m snn.shadow_report --log /var/lib/ghostit/shadow/snn/snn_shadow_log.jsonl
On a machine with NO attack running, every SNN flag is a false alarm, so flag rate / bucket = the false-alarm rate (label-free).
During a known lab run, compare flags inside the run window against flags outside it."""
import argparse
import json
import sys
from collections import Counter, defaultdict


def summarise(rows):
    ok = [r for r in rows if r.get("status") == "ok"]
    c = Counter()
    hourly = defaultdict(lambda: [0, 0])
    for r in ok:
        snn, live = bool(r.get("flag")), (r.get("live_alerts") or 0) > 0
        c["both" if snn and live else "snn_only" if snn else "live_only" if live else "neither"] += 1
        h = int(r["t"] // 3600) * 3600
        hourly[h][0] += 1
        hourly[h][1] += 1 if snn else 0
    scores = sorted(r["score"] for r in ok)
    q = lambda p: scores[min(len(scores) - 1, int(p * len(scores)))] if scores else None
    return {"buckets_scored": len(ok), "unavailable": len(rows) - len(ok), "agreement": dict(c),
            "snn_flag_rate": (sum(1 for r in ok if r.get("flag")) / len(ok)) if ok else None,
            "score_min_median_p99_max": [scores[0], q(0.5), q(0.99), scores[-1]] if scores else None,
            "threshold": ok[0]["threshold"] if ok else None,
            "hourly_flag_rate": {h: (v[1] / v[0]) for h, v in sorted(hourly.items())},
            "mean_cost_ms": (sum(r.get("cost_ms", 0) for r in ok) / len(ok)) if ok else None}


def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--log", required=True)
    a = ap.parse_args(argv)
    rows = []
    for line in open(a.log):
        try:
            rows.append(json.loads(line))
        except ValueError:
            pass
    r = summarise(rows)
    print("buckets scored %s (unavailable %s), threshold %s" % (r["buckets_scored"], r["unavailable"], r["threshold"]))
    print("SNN flag rate %s; agreement with live detector: %s" % (r["snn_flag_rate"], r["agreement"]))
    print("score min/median/p99/max: %s; mean cost %s ms/bucket" % (r["score_min_median_p99_max"], r["mean_cost_ms"]))
    for h, v in r["hourly_flag_rate"].items():
        print("  hour %d  flag rate %.3f" % (h, v))
    return 0


if __name__ == "__main__":
    sys.exit(main())
