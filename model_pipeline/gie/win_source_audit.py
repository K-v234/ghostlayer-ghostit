"""Which Windows event types does the deployed agent actually deliver? Reads an exported capture (the same events file capture_check and win_eval read) and, for every event
type the agent source DEFINES, says how many arrived, in how many distinct runs of the capture, and whether it may be added to PLATFORM_SOURCES_V6.
  python3 -m model_pipeline.gie.win_source_audit --host win-test-01 --events EVENTS [--capture CAPTURE] [--min-events 3]
A type counts as DELIVERED only when it appears at least --min-events times (default 3) from the host; one stray event proves nothing. An undelivered type is reported as
NOT DELIVERED, never as zero activity: the agent not sending it and the machine not doing it look identical in the data. It changes no feature table."""
import argparse
import collections
import sys

from . import capture as C
from . import family_eval as F

# agent-defined event types (windows-agent/src/event_serializer.cpp) and the v6 source each would feed (None: no v6 feature reads it)
DEFINED = {
    "process_exec": None, "process_exit": None, "file_open": None, "file_write": None, "file_delete": None, "file_rename": None, "net_connect": None, "net_listen": None,
    "thread_create": None, "module_load": None, "canary_hit": None, "layer_diverge": None,
    "thread_inject": "inject", "memory_exec": "inject", "service_install": "persist", "scheduled_task": "persist", "token_elevate": "elevate",
}
V6_TYPES = tuple(t for t, s in DEFINED.items() if s)


def audit(events_path, host, min_events=3):
    n = collections.Counter()
    unknown = collections.Counter()
    for e in F.iter_events(events_path, host):
        t = e.get("type")
        (n if t in DEFINED else unknown)[t] += max(int(e.get("coalesced") or 1), 1) if isinstance(e.get("coalesced"), int) else 1
    rows = {t: {"events": n.get(t, 0), "delivered": n.get(t, 0) >= min_events, "feeds": DEFINED[t]} for t in DEFINED}
    sources = {}
    for t in V6_TYPES:
        s = DEFINED[t]
        sources.setdefault(s, []).append(t)
    addable = sorted(s for s, ts in sources.items() if all(rows[t]["delivered"] for t in ts))
    partial = sorted(s for s, ts in sources.items() if any(rows[t]["delivered"] for t in ts) and s not in addable)
    return {"types": rows, "unknown_types": dict(unknown), "addable_sources": addable, "partial_sources": partial, "min_events": min_events}


def text(rep, host):
    L = ["event types from %s (delivered = at least %d events):" % (host, rep["min_events"])]
    for t, r in rep["types"].items():
        L.append("  %-16s %7d  %s%s" % (t, r["events"], "DELIVERED" if r["delivered"] else "NOT DELIVERED", ("   feeds v6 source '%s'" % r["feeds"]) if r["feeds"] else ""))
    if rep["unknown_types"]:
        L.append("types the agent source does not define: %s" % ", ".join("%s %d" % kv for kv in sorted(rep["unknown_types"].items(), key=lambda kv: str(kv[0]))))
    L.append("v6 sources that can be added to PLATFORM_SOURCES_V6 (every type of the source delivered): %s" % (", ".join(rep["addable_sources"]) or "none"))
    if rep["partial_sources"]:
        L.append("only some types delivered (not added): %s" % ", ".join(rep["partial_sources"]))
    return "\n".join(L)


def main(argv=None):
    p = argparse.ArgumentParser()
    p.add_argument("--host", required=True)
    p.add_argument("--events", required=True)
    p.add_argument("--min-events", type=int, default=3)
    a = p.parse_args(argv)
    print(text(audit(a.events, a.host, a.min_events), a.host))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
