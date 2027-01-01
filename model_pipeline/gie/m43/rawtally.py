"""An independent count of the native events, taken BEFORE windowing and with its own code (it shares nothing with extract.py except the definitions in the specification).
The run reconciles the extractor's totals against it; a difference fails the run (exit 5)."""
from __future__ import annotations

from collections import Counter

ENTROPY_EXACT = ("/dev/urandom", "/dev/random")


class RawTally:
    def __init__(self):
        self.types = Counter()
        self.c = Counter()

    def observe(self, e):
        t = e.get("type") or e.get("event_type") or ""
        p = e.get("path") or e.get("file") or ""
        p = p if isinstance(p, str) else str(p)
        self.types[t] += 1
        if t == "write":
            self.c["write_path" if p else "write_nopath"] += 1
        elif t == "rename":
            self.c["rename"] += 1
            if p:
                self.c["rename_path"] += 1
        elif t == "unlink":
            self.c["unlink"] += 1
        elif t == "entropy_read":
            self.c["entropy_exact" if p in ENTROPY_EXACT else "entropy_other"] += 1
