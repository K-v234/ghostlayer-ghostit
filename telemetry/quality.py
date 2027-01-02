"""Fleet telemetry quality ledger (offline). The lab showed one Linux VM and one Windows PC; a real deployment is many tenants, many endpoints, many agent
builds and OS versions, so missing identity data must be MEASURED CONTINUOUSLY per (customer, endpoint, agent build), not once in a lab.
This module is the arithmetic: a mergeable counter set per key (so it can be computed in parallel or inside the database), rates that say
"unknown" instead of 0 when nothing was seen, stream-gap estimates from sequence numbers, and a trust state per endpoint that downstream evidence code
may consult. It reads rows shaped like `ghost_events` (columns seen 2 Jan 2027: customer_id, machine_id, agent, type, boot_id, monotonic_sequence,
proc_start_ns, parent_start_ns, ppid, coalesced). Nothing here is wired into any live path, and no threshold here is a detection threshold.

Rules: a row with no value for a field counts as MISSING, never as present; occurrences (sum of coalesced, at least 1 per row) are kept beside rows;
an endpoint with too few rows is INSUFFICIENT, not trusted and not degraded."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple

KEY_FIELDS = ("customer_id", "machine_id", "agent")
_COUNTERS = ("rows", "occurrences", "no_start", "no_parent_start", "no_boot", "no_seq", "ppid_zero")


def _int(v: Any) -> Optional[int]:
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        return v
    if isinstance(v, str):
        try:
            return int(v)
        except ValueError:
            return None
    return None


def _s(v: Any) -> str:
    return v if isinstance(v, str) else ""


@dataclass
class Stats:
    rows: int = 0
    occurrences: int = 0
    no_start: int = 0
    no_parent_start: int = 0
    no_boot: int = 0
    no_seq: int = 0
    ppid_zero: int = 0
    # stream bookkeeping per boot: (count, min, max) of sequence numbers
    seq: Dict[str, Tuple[int, int, int]] = field(default_factory=dict)

    def add(self, row: Mapping[str, Any]) -> None:
        self.rows += 1
        c = _int(row.get("coalesced"))
        self.occurrences += c if c is not None and c >= 1 else 1
        if not (_int(row.get("proc_start_ns")) or 0) > 0:
            self.no_start += 1
        if not (_int(row.get("parent_start_ns")) or 0) > 0:
            self.no_parent_start += 1
        boot = _s(row.get("boot_id"))
        seq = _int(row.get("monotonic_sequence"))
        if not boot:
            self.no_boot += 1
        if not (seq or 0) > 0:
            self.no_seq += 1
        if _int(row.get("ppid")) == 0:
            self.ppid_zero += 1
        if boot and seq is not None and seq > 0:
            n, lo, hi = self.seq.get(boot, (0, seq, seq))
            self.seq[boot] = (n + 1, min(lo, seq), max(hi, seq))

    def merge(self, other: "Stats") -> "Stats":
        """Combine two ledgers built from DISJOINT row sets (same row never in both). Sequence ranges are merged by count, min and max."""
        out = Stats(**{k: getattr(self, k) + getattr(other, k) for k in _COUNTERS})
        for src in (self.seq, other.seq):
            for boot, (n, lo, hi) in src.items():
                if boot in out.seq:
                    n0, lo0, hi0 = out.seq[boot]
                    out.seq[boot] = (n0 + n, min(lo0, lo), max(hi0, hi))
                else:
                    out.seq[boot] = (n, lo, hi)
        return out

    def rate(self, counter: str) -> Optional[float]:
        """Share of rows where the thing is missing; None when there are no rows (no data is not 0%)."""
        if counter not in _COUNTERS or counter in ("rows", "occurrences"):
            raise ValueError("not a rate counter")
        return None if self.rows == 0 else getattr(self, counter) / self.rows

    def sequence_gaps(self) -> Dict[str, Any]:
        """Per boot: rows seen with a sequence, the span they cover, and the MINIMUM number of missing sequence numbers inside the span.
        It is a lower bound: losses at the very start or end of a boot are invisible, and duplicates would hide gaps (rows are de-duplicated upstream).
        It also counts a Linux agent RESTART as missing numbers (the outbox restarts its sequence at the time in microseconds: 80 to 89 million on
        owner data, 2 Jan 2027), so it overstates loss; telemetry.loss.gap_profile separates restart jumps from unexplained holes."""
        out: Dict[str, Any] = {}
        for boot, (n, lo, hi) in self.seq.items():
            span = hi - lo + 1
            out[boot] = {"seen": n, "span": span, "missing_at_least": max(0, span - n), "duplicates_suspected": n > span}
        return out


class Ledger:
    """Per (customer, endpoint, agent build) statistics."""

    def __init__(self) -> None:
        self.by_key: Dict[Tuple[str, str, str], Stats] = {}

    @staticmethod
    def key(row: Mapping[str, Any]) -> Tuple[str, str, str]:
        return tuple(_s(row.get(k)) for k in KEY_FIELDS)  # type: ignore[return-value]

    def add(self, row: Mapping[str, Any]) -> None:
        self.by_key.setdefault(self.key(row), Stats()).add(row)

    def extend(self, rows: Iterable[Mapping[str, Any]]) -> "Ledger":
        for r in rows:
            self.add(r)
        return self

    def merge(self, other: "Ledger") -> "Ledger":
        out = Ledger()
        for src in (self, other):
            for k, st in src.by_key.items():
                out.by_key[k] = out.by_key[k].merge(st) if k in out.by_key else Stats().merge(st)
        return out

    def rollup(self, by: str) -> Dict[str, Stats]:
        """Fleet view grouped by customer_id, machine_id or agent (agent build: the place where a version-specific gap shows up)."""
        if by not in KEY_FIELDS:
            raise ValueError("group by one of %s" % (KEY_FIELDS,))
        i = KEY_FIELDS.index(by)
        out: Dict[str, Stats] = {}
        for k, st in self.by_key.items():
            out[k[i]] = out[k[i]].merge(st) if k[i] in out else Stats().merge(st)
        return out


TRUSTED, DEGRADED, INSUFFICIENT = "trusted", "degraded", "insufficient"


def identity_trust(st: Stats, *, min_rows: int, max_missing_share: float) -> Dict[str, Any]:
    """Can process-identity claims about this endpoint's rows be made? The two parameters are the caller's stated policy (not a detection threshold).
    INSUFFICIENT when fewer than min_rows rows: no claim either way. DEGRADED when start time or boot id is missing above max_missing_share.
    Reasons are listed so a reader sees why."""
    if min_rows < 1 or not 0.0 <= max_missing_share <= 1.0:
        raise ValueError("bad policy")
    if st.rows < min_rows:
        return {"state": INSUFFICIENT, "reasons": ["only %d rows, need %d" % (st.rows, min_rows)]}
    reasons = []
    for counter, label in (("no_start", "process start time"), ("no_boot", "boot id"), ("no_seq", "sequence number")):
        r = st.rate(counter)
        if r is not None and r > max_missing_share:
            reasons.append("%s missing on %.1f%% of rows" % (label, 100 * r))
    return {"state": DEGRADED if reasons else TRUSTED, "reasons": reasons}


# The same counters as one database-side aggregation, so a fleet can be measured where the rows already live instead of pulling them out.
# Column names are the ones listed by system.columns for ghostit.ghost_events on 2 Jan 2027. NOT applied anywhere by this module.
CLICKHOUSE_AGGREGATE_SQL = """SELECT customer_id, machine_id, agent,
  count() AS rows, sum(greatest(coalesced, 1)) AS occurrences,
  countIf(proc_start_ns = 0) AS no_start, countIf(parent_start_ns = 0) AS no_parent_start,
  countIf(boot_id = '') AS no_boot, countIf(monotonic_sequence = 0) AS no_seq, countIf(ppid = 0) AS ppid_zero
FROM ghostit.ghost_events
WHERE received_dt >= toDateTime({since}) AND received_dt < toDateTime({until})
GROUP BY customer_id, machine_id, agent"""
