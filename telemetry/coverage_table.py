"""Generated telemetry coverage table (offline). Two tables, both computed, never typed by hand:
  A. every registered native event type: platforms, canonical type, whether the sender already maps it, whether the LIVE feature extractor
     consumes it (static reading, see consumer_matrix);
  B. for each contract field, the availability state the real Linux and Windows adapters give on each conformance scenario.
Regenerate:  python -m telemetry.coverage_table > telemetry/COVERAGE.md   (a test fails when the committed file is stale)."""
from __future__ import annotations

from typing import List

from . import consumer_matrix as CM, linux_adapter as L, windows_adapter as W
from .conformance import SCENARIOS
from .registry import CONTRACT_VERSION, FIELDS, NATIVE_EVENTS


def _abbr(state) -> str:
    return {"observed": "obs", "observed_zero": "obs0", "missing": "MISS", "unsupported": "UNSUP", "not_collected": "NOTCOL",
            "truncated": "trunc", "partial": "part", "derived": "der", "unexercised": "unex"}[state.value]


def render() -> str:
    out: List[str] = []
    out.append("# Telemetry coverage (generated, do not edit)\n")
    out.append("Contract %s. Regenerate with `python -m telemetry.coverage_table > telemetry/COVERAGE.md`; a test fails if this file is stale.\n" % CONTRACT_VERSION)
    out.append("Evidence class: CODE-DERIVED (registry, adapters, static reading of the live extractor). Says what the code can do, not what any capture contained.\n")
    rows = CM.matrix()
    cons = sum(r["consumed_by"] != "NOT CONSUMED" for r in rows)
    out.append("## A. Event types: %d registered, %d consumed by the live extractor, %d not\n" % (len(rows), cons, len(rows) - cons))
    out.append("| native type | platforms | canonical | sender maps it | live extractor |")
    out.append("|---|---|---|---|---|")
    by = {e.native_type: e for e in NATIVE_EVENTS}
    for r in rows:
        e = by[r["native_type"]]
        c = r["consumed_by"] + (" (%s)" % r["condition"] if r["condition"] else "")
        out.append("| %s | %s | %s | %s | %s |" % (r["native_type"], "/".join(r["platforms"]), r["canonical_type"] or "-",
                                                    "yes" if e.mapped_by_sender else "no", c))
    out.append("")
    names = [s[0] for s in SCENARIOS]
    out.append("## B. Field availability from the real adapters, per scenario (L = Linux, W = Windows)\n")
    out.append("Legend: obs observed, obs0 observed zero, MISS missing, UNSUP unsupported, NOTCOL not collected, trunc truncated.\n")
    out.append("| field | " + " | ".join(names) + " |")
    out.append("|---|" + "---|" * len(names))
    recs = [(L.adapt(s[1]), W.adapt(s[2])) for s in SCENARIOS]
    for f in FIELDS:
        cells = []
        for a, b in recs:
            x, y = _abbr(a.get(f.name).state), _abbr(b.get(f.name).state)
            cells.append("%s" % x if x == y else "L %s / W %s" % (x, y))
        out.append("| %s | %s |" % (f.name, " | ".join(cells)))
    out.append("")
    return "\n".join(out)


if __name__ == "__main__":
    print(render())
