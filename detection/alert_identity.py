"""Gives alerts the identity their raw events already carry.

The detection engine forwards alerts that name a process (pid, parent pid) but not the machine or tenant it ran on, so stored alerts could not be
tied to an endpoint and some had no tenant at all. Raw events do carry both. This remembers, for each recent (pid, ppid), which machine and tenant it
was seen on, and fills in the missing fields of an alert from that memory.

Rules, chosen so that a wrong answer is never produced:
 - an alert that already has a field keeps it (nothing is overwritten);
 - a (pid, ppid) seen on two different machines or tenants is ambiguous and is left unstamped;
 - memory is bounded and old entries are forgotten, so a reused pid cannot carry an old machine forward for long."""
from collections import OrderedDict

AMBIGUOUS = object()


class IdentityIndex:
    def __init__(self, size=200_000, max_age_s=900):
        self._m = OrderedDict()          # (pid, ppid) -> (customer_id, machine_id, seen_at) or AMBIGUOUS
        self._size, self._age = size, max_age_s

    def observe(self, events, now):
        m = self._m
        for e in events:
            mid, cid = e.get("machine_id") or "", e.get("customer_id") or ""
            if not mid:
                continue
            k = (int(e.get("pid") or 0), int(e.get("ppid") or 0))
            cur = m.get(k)
            if cur is AMBIGUOUS:
                continue
            if cur is not None and (cur[0], cur[1]) != (cid, mid) and now - cur[2] <= self._age:
                m[k] = AMBIGUOUS
            else:
                m[k] = (cid, mid, now)
                m.move_to_end(k)
        while len(m) > self._size:
            m.popitem(last=False)

    def stamp(self, alerts, now):
        """Fill machine_id / customer_id of alerts that lack them. Returns how many alerts were changed."""
        n = 0
        for a in alerts:
            if a.get("machine_id") and a.get("customer_id"):
                continue
            hit = self._m.get((int(a.get("pid") or 0), int(a.get("ppid") or 0)))
            if hit is None or hit is AMBIGUOUS or now - hit[2] > self._age:
                continue
            cid, mid, _ = hit
            changed = False
            if not a.get("machine_id") and mid:
                a["machine_id"] = mid; changed = True
            if not a.get("customer_id") and cid:
                a["customer_id"] = cid; changed = True
            n += changed
        return n
