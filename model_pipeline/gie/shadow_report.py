"""Summarise the shadow log: how often the candidate and the live detector disagree, per machine. Unavailable windows are counted, never scored as 0.
Disagreement is not accuracy: nobody has labelled these windows. Usage: python3 -m model_pipeline.gie.shadow_report --log FILE"""
import argparse, collections, json, sys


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
        c["both_flag" if flag and live else "candidate_only" if flag else "live_only" if live else "neither"] += 1
    return {m: dict(c) for m, c in per.items()}


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--log", required=True)
    for m, c in summarize(p.parse_args(argv).log).items():
        ok = c["windows"] - c.get("unavailable", 0)
        print("%s: %d windows, %d unavailable, scored %d: both %d, candidate only %d, live only %d, neither %d" % (
            m or "(no machine)", c["windows"], c.get("unavailable", 0), ok, c.get("both_flag", 0), c.get("candidate_only", 0), c.get("live_only", 0), c.get("neither", 0)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
