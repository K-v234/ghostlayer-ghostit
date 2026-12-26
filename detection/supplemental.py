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
import os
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


def _noop_confirm(self):
    return None


if not hasattr(SupplementalPoller, "confirm"):
    SupplementalPoller.confirm = _noop_confirm


class SupplementalTopicReader(SupplementalPoller):
    """Same interface as SupplementalPoller (start, stop, drain, degraded, stats) but reads the dedicated Redpanda topic the
    storage lane fills with /tmp and /dev/shm file opens. No pipeline, no HTTP. Each event gets a stable id (partition and
    offset) and is delivered once; a re-produced copy of the same event (event_uuid, or machine/pid/ts/file) is dropped."""

    def __init__(self, consumer_factory, topic, floor=0, poll_cap=500, tp_factory=None, **kw):
        super().__init__("topic://" + topic, floor=floor, get=lambda u, t: {}, **kw)
        self._factory, self._consumer, self.poll_cap = consumer_factory, None, poll_cap
        self._topic, self._tp_factory = topic, tp_factory
        # Offsets are committed by hand and only for messages the engine has already taken out of the queue (see drain): auto-commit
        # used to acknowledge messages that were still waiting in memory, so a restart skipped them.
        self._last_offsets = {}   # partition -> next offset, for every message the reader has finished with
        self._handed = None       # snapshot taken by drain(): handed to the engine, NOT yet safe to commit
        self._confirmed = None    # snapshot the engine has finished analysing (confirm()): the only thing that is committed
        self._seen_keys: OrderedDict = OrderedDict()
        self.stats.update({"malformed": 0, "duplicates": 0})

    def _fail(self, ex):
        self.stats["call_failures"] += 1
        self._fails += 1
        if self._fails >= self.breaker_fails and not self.degraded:
            self._open_until = self._clock() + self.breaker_cooldown
            self.stats["breaker_opens"] += 1
            self._was_open = True
            self._consumer = None
            log.warning("supplemental topic reader degraded: %d consecutive failures (%s); pausing %.0fs. "
                        "Main event stream is unaffected.", self._fails, ex, self.breaker_cooldown)

    def drain(self) -> list:
        with self._lock:
            out = list(self._out)
            self._out.clear()
            self._handed = dict(self._last_offsets)  # everything recorded so far has now left the queue
        return out

    def confirm(self) -> None:
        """The engine finished the cycle that used what drain() returned: only now may those offsets be committed (WI-PL-03). Before
        this, a crash during the cycle re-reads the events; they were committed on the next poll, mid-cycle, so a restart skipped them."""
        with self._lock:
            if self._handed is not None:
                self._confirmed, self._handed = self._handed, None

    def _commit_handed(self) -> None:
        snap, self._confirmed = self._confirmed, None
        if not snap or self._consumer is None:
            return
        try:
            tp = self._tp_factory
            if tp is None:
                from confluent_kafka import TopicPartition as tp
            self._consumer.commit(offsets=[tp(self._topic, p, o) for p, o in snap.items()], asynchronous=True)
        except Exception as ex:
            log.warning("supplemental topic reader could not commit offsets (%s): they will be re-read", ex)

    def _done(self, msg) -> None:
        with self._lock:
            self._last_offsets[int(msg.partition())] = int(msg.offset()) + 1

    def poll_once(self) -> None:
        if self.degraded:
            return
        if self._was_open:
            self._was_open = False
            log.warning("supplemental topic reader resuming after cooldown")
        self.stats["polls"] += 1
        if self._consumer is None:
            try:
                self._consumer = self._factory()
            except Exception as ex:
                self._fail(ex)
                return
        self._commit_handed()
        for n in range(self.poll_cap):
            try:
                msg = self._consumer.poll(0.5 if n == 0 else 0)
            except Exception as ex:
                self._fail(ex)
                return
            if msg is None:
                break
            err = msg.error()
            if err:
                if "PARTITION_EOF" in str(err):
                    break
                self._fail(err)
                return
            self._fails = 0
            try:
                e = json.loads(msg.value())
                if not isinstance(e, dict):
                    raise ValueError("not an object")
            except Exception:
                self.stats["malformed"] += 1
                self._done(msg)
                continue
            key = e.get("event_uuid") or "%s:%s:%s:%s" % (e.get("machine_id"), e.get("pid"), e.get("ts"), e.get("file"))
            if key in self._seen_keys:
                self.stats["duplicates"] += 1
                self._done(msg)
                continue
            self._seen_keys[key] = None
            if len(self._seen_keys) > self._seen_cap:
                self._seen_keys.popitem(last=False)
            e["id"] = (int(msg.partition()) << 40) | int(msg.offset())
            self._accept(e)
            self._done(msg)  # recorded only AFTER it is queued, so a snapshot never covers a message that is not in the queue

    @classmethod
    def from_env(cls, floor=0):
        from confluent_kafka import Consumer
        from alert_publisher import _kafka_sasl
        brokers = os.environ.get("GHOST_BROKERS", "redpanda:9092")
        topic = os.environ.get("GHOST_TOPIC_SUPPLEMENTAL", "ghost.events.supplemental.v1")
        group = os.environ.get("GHOST_TOPIC_SUPP_GROUP", "ghost-detection-v1-supp")

        def factory():
            c = Consumer({**_kafka_sasl(), "bootstrap.servers": brokers, "group.id": group,
                          "auto.offset.reset": "latest", "enable.auto.commit": False, "session.timeout.ms": 30000})
            c.subscribe([topic])
            return c
        return cls(factory, topic, floor=floor)
