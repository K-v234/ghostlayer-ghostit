"""Feature-consumer matrix (Phase 3 measurement tool): which registered native event types does the LIVE 17-feature extractor
(detection/behavioral/features.py) consume? Read-only: the extractor is parsed as text, never imported or changed, and no detection
behaviour is touched. Static reading of the source: it says what the code can consume, not what any capture contained."""
from __future__ import annotations

import os
import re
from typing import Dict, List

from . import registry as R

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FEATURES = os.path.join(ROOT, "detection", "behavioral", "features.py")
SHADOW_COMMS = ("vssadmin", "wmic", "bcdedit")


def _tuple(src: str, name: str):
    m = re.search(r"^%s\s*=\s*\(([^)]*)\)" % name, src, re.M)
    return tuple(re.findall(r'"([a-z_]+)"', m.group(1))) if m else ()


def read_consumption(path: str = FEATURES) -> Dict:
    with open(path, encoding="utf-8") as fh:
        src = fh.read()
    body = src.split("def add_event", 1)[1].split("def compute", 1)[0]
    branches = {"exec": _tuple(src, "EXEC_TYPES"), "connect": _tuple(src, "CONNECT_TYPES"), "write": _tuple(src, "WRITE_TYPES")}
    tuples = re.findall(r'elif t in \(([^)]*)\):', body)
    branches["privilege"] = tuple(re.findall(r'"([a-z_]+)"', tuples[0])) if tuples else ()
    for label, name in (("open", "open"), ("auth", "auth_failure"), ("mmap", "mmap_exec"), ("mprotect", "mprotect")):
        if re.search(r'(?:if|elif) t == "%s":' % name, body):
            branches[label] = (name,)
    branches["key"] = "type" if 'event.get("type"' in body else "unknown"
    branches["shadow_comm_exact"] = tuple(c for c in SHADOW_COMMS if '"%s"' % c in body)
    branches["open_needs_write_flag"] = "flags & 0x1" in body
    return branches


def matrix(path: str = FEATURES) -> List[Dict]:
    c = read_consumption(path)
    consumed = {}
    for label in ("exec", "connect", "write", "privilege", "open", "auth", "mmap", "mprotect"):
        for n in c.get(label, ()):
            consumed[n] = label
    rows = []
    for e in R.NATIVE_EVENTS:
        label = consumed.get(e.native_type)
        cond = ""
        if label == "open":
            cond = "only when flags has a write bit (0x1 or 0x2); otherwise ignored" if c["open_needs_write_flag"] else ""
        rows.append({"native_type": e.native_type, "platforms": e.platforms, "canonical_type": e.canonical_type,
                     "consumed_by": label or "NOT CONSUMED", "condition": cond})
    return rows


def unconsumed(path: str = FEATURES) -> List[str]:
    return [r["native_type"] for r in matrix(path) if r["consumed_by"] == "NOT CONSUMED"]


def main() -> None:
    c = read_consumption()
    print("extractor reads event key:", c["key"], "| exact shadow comm names:", ", ".join(c["shadow_comm_exact"]))
    for r in matrix():
        print("%-16s %-20s %-14s %s %s" % (r["native_type"], "/".join(r["platforms"]), r["canonical_type"] or "-", r["consumed_by"], r["condition"]))


if __name__ == "__main__":
    main()
