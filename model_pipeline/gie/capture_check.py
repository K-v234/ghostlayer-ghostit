"""Quick look at a Windows capture before any evaluation: events per scenario run (types and programs) and, for network scenarios, who connected where.
  python3 -m model_pipeline.gie.capture_check --host win-test-01 --events EVENTS --capture CAPTURE [--net beacon,web]
It tells whether each workload left the events it should (a silent scenario is a broken workload); it is not an evaluation and says nothing about detection."""
import argparse
import collections

from . import capture as C
from . import family_eval as F


def _runs(events_path, capture_path, host):
    per = C.periods(capture_path, F.catalogue()).get(host) or []
    ev = sorted(F.iter_events(events_path, host), key=lambda e: e["ts"])
    return [(p, [e for e in ev if p["start"] <= e["ts"] <= p["end"]]) for p in per if p["kind"] == "run"]


def rows(events_path, capture_path, host):
    out = []
    for p, es in _runs(events_path, capture_path, host):
        t = collections.Counter(e.get("type") for e in es)
        c = collections.Counter((e.get("comm") or "?") for e in es)
        out.append({"scenario": p["scenario_id"], "events": len(es), "types": t.most_common(4), "programs": c.most_common(2), "silent": len(es) == 0})
    return out


def net_rows(events_path, capture_path, host, words=("beacon", "web")):
    out = []
    for p, es in _runs(events_path, capture_path, host):
        if not any(w in p["scenario_id"] for w in words):
            continue
        ns = [e for e in es if e.get("type") == "net_connect"]
        out.append({"scenario": p["scenario_id"], "net_connect": len(ns), "programs": collections.Counter((e.get("comm") or "?") for e in ns).most_common(3),
                    "destinations": collections.Counter((e.get("daddr") or "?") for e in ns).most_common(3)})
    return out


def _fmt(kv):
    return ", ".join("%s %d" % x for x in kv)


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--host", required=True)
    p.add_argument("--events", required=True)
    p.add_argument("--capture", required=True)
    p.add_argument("--net", default="beacon,web", help="scenario id words that get the network table; empty for none")
    a = p.parse_args(argv)
    rs = rows(a.events, a.capture, a.host)
    for r in rs:
        print("%s: %d ev | %s | %s%s" % (r["scenario"], r["events"], _fmt(r["types"]), _fmt(r["programs"]), "   <-- SILENT" if r["silent"] else ""))
    print("%d runs, %d silent" % (len(rs), sum(1 for r in rs if r["silent"])))
    if a.net:
        print("network connects:")
        for r in net_rows(a.events, a.capture, a.host, tuple(x for x in a.net.split(",") if x)):
            print("%s: %d | %s | %s" % (r["scenario"], r["net_connect"], _fmt(r["programs"]), _fmt(r["destinations"])))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
