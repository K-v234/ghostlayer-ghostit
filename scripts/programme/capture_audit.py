#!/usr/bin/env python3
"""Read-only capture audit (Phase 1 owner check). Reads one or more events.jsonl files (the lab export described in
docs/runbooks/lab-capture.md) and prints AGGREGATE counts only: no paths, command lines, user names or any event text is printed or written.
It answers, per platform and event type: how many events, which keys are present, how often a numeric key is 0 (0 cannot be told from
"missing": the mapper writes missing ids as 0), whether `ts` looks like a monotonic clock or wall-clock nanoseconds, duplicate event ids,
and how many rows could not be parsed. Standard library only. Writes nothing, changes nothing.
Usage: python3 capture_audit.py FILE [FILE ...]   (add --json for machine-readable output)"""
import json
import sys
from collections import Counter, defaultdict

ID_KEYS = ("pid", "ppid", "uid", "start_time_ns", "parent_start_time_ns", "process_start_time_ns")
WALL_NS_MIN = 1_000_000_000_000_000_000      # ns since 1970 is ~1.7e18 in 2026; a monotonic clock since boot is far smaller


def _num(v):
    """A JSON export from ClickHouse writes 64-bit integers as strings; read a numeric string as a number, anything else as None."""
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return v
    if isinstance(v, str):
        try:
            return int(v)
        except ValueError:
            return None
    return None


def audit(paths):
    groups = defaultdict(lambda: {"n": 0, "keys": Counter(), "zero": Counter(), "empty": Counter(), "ts_wall": 0, "ts_mono": 0, "ts_none": 0})
    seen, dup, bad, total = set(), 0, 0, 0
    for p in paths:
        with open(p, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                total += 1
                try:
                    r = json.loads(line)
                    if not isinstance(r, dict):
                        raise ValueError
                except ValueError:
                    bad += 1
                    continue
                eid = r.get("event_uuid")
                if isinstance(eid, str) and eid:
                    if eid in seen:
                        dup += 1
                    else:
                        seen.add(eid)
                g = groups[(str(r.get("platform", "unknown")), str(r.get("type", r.get("event_type", "unknown"))))]
                g["n"] += 1
                for k, v in r.items():
                    g["keys"][k] += 1
                    if k in ID_KEYS and _num(v) == 0 and _num(v) is not None:
                        g["zero"][k] += 1
                    if isinstance(v, str) and v == "":
                        g["empty"][k] += 1
                ts = _num(r.get("ts"))
                if ts is not None:
                    g["ts_wall" if ts >= WALL_NS_MIN else "ts_mono"] += 1
                else:
                    g["ts_none"] += 1
    return {"rows": total, "unparseable": bad, "duplicate_event_uuid": dup,
            "groups": [{"platform": k[0], "type": k[1], "n": g["n"], "keys": dict(sorted(g["keys"].items())),
                        "zero_valued_id_keys": dict(sorted(g["zero"].items())), "empty_string_keys": dict(sorted(g["empty"].items())),
                        "ts_looks_wall_ns": g["ts_wall"], "ts_looks_monotonic": g["ts_mono"], "ts_absent": g["ts_none"]}
                       for k, g in sorted(groups.items())]}


def text(rep):
    out = ["rows %d, unparseable %d, duplicate event_uuid %d" % (rep["rows"], rep["unparseable"], rep["duplicate_event_uuid"]), ""]
    for g in rep["groups"]:
        out.append("%s / %s: n=%d  ts wall=%d mono=%d none=%d" % (g["platform"], g["type"], g["n"], g["ts_looks_wall_ns"], g["ts_looks_monotonic"], g["ts_absent"]))
        out.append("   keys: " + ", ".join("%s=%d" % kv for kv in g["keys"].items()))
        if g["zero_valued_id_keys"]:
            out.append("   zero-valued ids: " + ", ".join("%s=%d" % kv for kv in g["zero_valued_id_keys"].items()))
    return "\n".join(out)


def main(argv):
    args = [a for a in argv if a != "--json"]
    if not args:
        print(__doc__)
        return 2
    rep = audit(args)
    print(json.dumps(rep, indent=1, sort_keys=True) if "--json" in argv else text(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
