#!/usr/bin/env python3
"""Read-only adapter audit. Reads JSONEachRow samples of ghostit.ghost_events (runbook docs/runbooks/lab-capture.md, identity columns included), runs
telemetry.stored_adapter over every row and prints AGGREGATE counts only: no paths, command lines, user names or any event text. Standard library plus the
repository's telemetry package. Writes nothing, changes nothing, touches no database.
Per (platform, type): rows, occurrences (sum of coalesced), how often each contract field is observed or in another state, how often a process instance
id can be derived, and per endpoint: the agent values seen, identity-missing rates, and the lower bound of missing sequence numbers.
Usage (from the repository root): python3 -m telemetry.adapter_audit FILE [FILE ...] [--json]
Lives in telemetry/ because only this package (and evidence/) may import it: the isolation test in test_registry.py keeps live modules independent."""
import json
import sys
from collections import Counter, defaultdict

from . import entity, quality
from .stored_adapter import NotTelemetry, adapt_row, occurrences

FIELDS = ("pid", "ppid", "process_start_time_ns", "parent_start_time_ns", "boot_id", "monotonic_sequence", "event_id", "path", "dst_addr", "comm")


def audit(paths):
    per = defaultdict(lambda: {"rows": 0, "occ": 0, "inst": 0, "states": defaultdict(Counter)})
    ledger = quality.Ledger()
    skipped = Counter()
    agents = defaultdict(Counter)
    total = 0
    for p in paths:
        with open(p, encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                total += 1
                try:
                    row = json.loads(line)
                    rec = adapt_row(row)
                except NotTelemetry:
                    skipped["pipeline_row"] += 1
                    continue
                except (ValueError, TypeError):
                    skipped["unreadable_or_no_type"] += 1
                    continue
                plat = rec.get("source_platform").value or "unknown"
                g = per[(plat, rec.native_type)]
                g["rows"] += 1
                g["occ"] += occurrences(rec)
                for f in FIELDS:
                    g["states"][f][rec.get(f).state.value] += 1
                if entity.process_entity_id(rec, row.get("machine_id")).state.value == "derived":
                    g["inst"] += 1
                ledger.add(row)
                agents[row.get("machine_id") or ""][row.get("agent") or "(empty)"] += 1
    ends = {}
    for k, st in ledger.by_key.items():
        gaps = st.sequence_gaps()
        ends["|".join(k)] = {"rows": st.rows, "occurrences": st.occurrences,
                             **{c: st.rate(c) for c in ("no_start", "no_boot", "no_seq", "ppid_zero")},
                             "boots": len(gaps), "missing_seq_at_least": sum(g["missing_at_least"] for g in gaps.values()),
                             "dup_suspected_boots": sum(1 for g in gaps.values() if g["duplicates_suspected"])}
    return {"rows_read": total, "skipped": dict(skipped),
            "groups": {"%s/%s" % k: {"rows": v["rows"], "occurrences": v["occ"], "instance_id_derivable": v["inst"],
                                     "field_states": {f: dict(c) for f, c in v["states"].items()}} for k, v in sorted(per.items())},
            "endpoints": ends, "agents_by_machine": {m: dict(c) for m, c in agents.items()}}


def main(argv):
    args = [a for a in argv if not a.startswith("--")]
    if not args:
        print(__doc__)
        return 2
    r = audit(args)
    if "--json" in argv:
        print(json.dumps(r, indent=1, sort_keys=True))
        return 0
    print("rows read %d, skipped %s" % (r["rows_read"], r["skipped"]))
    for name, g in r["groups"].items():
        print("\n%s: rows %d, occurrences %d, process instance id derivable on %d (%.1f%%)" % (
            name, g["rows"], g["occurrences"], g["instance_id_derivable"], 100.0 * g["instance_id_derivable"] / g["rows"]))
        for f, c in g["field_states"].items():
            print("   %-22s %s" % (f, ", ".join("%s %d" % kv for kv in sorted(c.items()))))
    print("\nper endpoint (customer|machine|agent):")
    for k, e in r["endpoints"].items():
        print("  %s: %s" % (k, {a: (round(b, 4) if isinstance(b, float) else b) for a, b in e.items()}))
    print("\nagent values by machine:", r["agents_by_machine"])
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
