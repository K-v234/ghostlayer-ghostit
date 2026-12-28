"""Summarise the shadow log: how often the candidate and the live detector disagree, per machine. Unavailable windows are counted, never scored as 0.
Disagreement is not accuracy: nobody has labelled these windows. Usage: python3 -m model_pipeline.gie.shadow_report --log FILE"""
import argparse, collections, json, sys, time


def summarize(path):
    per = collections.defaultdict(lambda: collections.Counter())
    for line in open(path, encoding="utf-8"):
        try:
            r = json.loads(line)
        except ValueError:
            continue
        c = per[r.get("machine", "")]
        c["windows"] += 1
        if r.get("status") != "ok":
            c["unavailable"] += 1
            continue
        flag, live = bool(r.get("flag")), r.get("active_alerts", 0) > 0
        if flag and r.get("top"):
            c["top:" + r["top"][0][0]] += 1                 # the feature that pushed a flagged window over the threshold
        if r.get("candidate") is not None:
            c["hour:%s:%d" % (time.strftime("%Y-%m-%d %H", time.localtime(r.get("t", 0))), 1 if flag else 0)] += 1
        c["both_flag" if flag and live else "candidate_only" if flag else "live_only" if live else "neither"] += 1
    return {m: dict(c) for m, c in per.items()}


def feature_breakdown(c):
    return sorted(((k[4:], v) for k, v in c.items() if k.startswith("top:")), key=lambda kv: -kv[1])


def hourly(c):
    out = collections.defaultdict(lambda: [0, 0])
    for k, v in c.items():
        if k.startswith("hour:"):
            _, h, f = k.rsplit(":", 2)[0], k[5:-2], k[-1]
            out[h][int(f)] += v
    return {h: (v[1], v[0] + v[1]) for h, v in sorted(out.items())}


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--log", required=True)
    for m, c in summarize(p.parse_args(argv).log).items():
        fb = feature_breakdown(c)
        ok = c["windows"] - c.get("unavailable", 0)
        print("%s: %d windows, %d unavailable, scored %d: both %d, candidate only %d, live only %d, neither %d" % (
            m or "(no machine)", c["windows"], c.get("unavailable", 0), ok, c.get("both_flag", 0), c.get("candidate_only", 0), c.get("live_only", 0), c.get("neither", 0)))
        if fb:
            print("   flagged windows were pushed over by: " + ", ".join("%s %d" % kv for kv in fb[:5]))
        hr = hourly(c)
        if hr:
            print("   flagged/scored by hour: " + ", ".join("%s:00 %d/%d" % (h, f, n) for h, (f, n) in list(hr.items())[-6:]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
