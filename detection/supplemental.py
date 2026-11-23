"""
Ghost IT -- supplemental event poller (off the detection hot path)

Some events never pass through the gateway (auth-log tailer, /tmp and
/dev/shm file opens); the detection engine reads them from the pipeline
store.  That used to happen INSIDE the detection loop with blocking HTTP
calls (15 s timeout each, four per cycle), so a slow pipeline stalled
detection and made it shed events.  It also re-delivered the latest 50
auth failures on every cycle.

Blueprint contract: "a slow downstream HTTP call must not stop event
processing" and "stable event IDs, idempotent consumers".

This module:
  * polls in a background thread with short timeouts;
  * opens a circuit breaker after repeated failures and reports the
    degraded state (never silently);
  * delivers each event id exactly once (bounded memory);
  * keeps a bounded hand-off queue, counting what it had to drop;
  * lets the detection loop read the result with drain(), which never
    touches the network.
"""
from __future__ import annotations

import json
import logging
import threading
import time
import urllib.request
from collections import OrderedDict, deque
from typing import Callable, Optional

log = logging.getLogger(__name__)

PATH_PREFIXES = ("/tmp/", "/dev/shm/")


def http_get_json(url: str, headers: dict, timeout: float) -> dict:
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read())


class SupplementalPoller:
    def __init__(self, base_url: str, headers: Optional[dict] = None, floor: int = 0,
                 interval: float = 2.0, timeout: float = 3.0,
                 seen_cap: int = 50000, queue_cap: int = 5000,
                 breaker_fails: int = 3, breaker_cooldown: float = 30.0,
                 get: Optional[Callable[[str, float], dict]] = None,
                 clock: Callable[[], float] = time.monotonic):
        self.base = base_url.rstrip("/")
        self.floor = floor
        self.interval = interval
        self.timeout = timeout
        self.breaker_fails = breaker_fails
        self.breaker_cooldown = breaker_cooldown
        hdrs = dict(headers or {})
        self._get = get or (lambda url, t: http_get_json(url, hdrs, t))
        self._clock = clock
        self._seen: OrderedDict = OrderedDict()
        self._seen_cap = seen_cap
        self._out: deque = deque()
        self._queue_cap = queue_cap
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._fails = 0
        self._open_until = 0.0
        self._was_open = False
        self.max_seen_id = 0
        self.stats = {"polls": 0, "call_failures": 0, "breaker_opens": 0,
                      "delivered": 0, "dropped": 0}

    # -- state ---------------------------------------------------------
    @property
    def degraded(self) -> bool:
        return self._clock() < self._open_until

    # -- one poll (runs in the background thread) -----------------------
    def _call(self, path: str) -> Optional[dict]:
        try:
            data = self._get(f"{self.base}{path}", self.timeout)
        except Exception as ex:
            self.stats["call_failures"] += 1
            self._fails += 1
            if self._fails >= self.breaker_fails and not self.degraded:
                self._open_until = self._clock() + self.breaker_cooldown
                self.stats["breaker_opens"] += 1
                self._was_open = True
                log.warning("supplemental poller degraded: %d consecutive failures (%s); "
                            "pausing %.0fs. Main event stream is unaffected.",
                            self._fails, ex, self.breaker_cooldown)
            return None
        self._fails = 0
        return data if isinstance(data, dict) else {}

    def _accept(self, e: dict) -> None:
        eid = e.get("id")
        if eid is None:
            return
        if eid in self._seen:
            return
        self._seen[eid] = None
        if len(self._seen) > self._seen_cap:
            self._seen.popitem(last=False)
        with self._lock:
            if len(self._out) >= self._queue_cap:
                self._out.popleft()
                self.stats["dropped"] += 1
            self._out.append(e)
            self.stats["delivered"] += 1

    def poll_once(self) -> None:
        if self.degraded:
            return
        if self._was_open:
            self._was_open = False
            log.warning("supplemental poller resuming after cooldown")
        self.stats["polls"] += 1
        probe = self._call("/events?limit=1&offset=0&min_score=0")
        if probe is not None:
            pe = probe.get("events", [])
            if pe:
                self.max_seen_id = pe[0].get("id", self.max_seen_id) or self.max_seen_id
        for prefix in PATH_PREFIXES:
            if self.degraded:
                return
            d = self._call(f"/events/file-opens?path_prefix={prefix}&since_id={self.floor}&limit=50")
            if d is None:
                continue
            for e in d.get("events", []):
                if e.get("id", 0) > self.max_seen_id - 10000:
                    self._accept(e)
        if self.degraded:
            return
        d = self._call("/events?limit=50&type=auth_failure")
        if d is not None:
            for e in d.get("events", []):
                if e.get("id", 0) > self.floor:
                    self._accept(e)

    # -- hot-path side: memory only --------------------------------------
    def drain(self) -> list:
        with self._lock:
            out = list(self._out)
            self._out.clear()
        return out

    # -- thread ----------------------------------------------------------
    def _run(self) -> None:
        while not self._stop.is_set():
            try:
                self.poll_once()
            except Exception as ex:      # never let the poller die
                log.error("supplemental poller error: %s", ex)
            self._stop.wait(self.interval)

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="supplemental-poller", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
