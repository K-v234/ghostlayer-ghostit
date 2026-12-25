"""Incident bridge.

The ransomware lane (C15) and the exfiltration rule (C20) run in their own container and publish their alerts only to
ghost.alerts.v1. Nothing turned those alerts into PostgreSQL alert and incident rows since the old path went through the
retired pipeline. This thread reads the topic, picks out exactly those two rules and hands them to the same AlertCorrelator
the detection engine uses for its own detections, so they become alerts and incidents like every other source.

Own consumer group (ghost-detection-v1-bridge); manual commit after each batch was handed to the correlator.
IncidentStore never raises (it spills while PostgreSQL is down), so a batch is always committed.
"""
import collections
import json
import logging
import os
import threading
import time

log = logging.getLogger("incident_bridge")

# lane rule id -> AlertSource value (same mapping the engine used for these rules)
RULES = {"C15_EVT_RANSOMWARE": "c15_ransomware", "C20_EXFILTRATION": "behavioral_ai"}
SEVERITIES = ("critical", "high", "medium")


def _canary_fields(a):
    """A canary hit (published by the canary service) is an alert from the deception source: a decoy was touched, which has no
    legitimate reason, so it is critical. A hit without a tenant is not turned into an incident (it would belong to nobody)."""
    cust = a.get("customer_id") if isinstance(a.get("customer_id"), str) else ""
    if not cust:
        return None
    reasons = [r for r in (a.get("reasons") or []) if isinstance(r, str)]
    what = a.get("file") if isinstance(a.get("file"), str) and a.get("file") else (reasons[2] if len(reasons) > 2 else "decoy")
    host = str(a.get("machine_id") or a.get("host") or "localhost")
    raw = {"customer_id": cust, "machine_id": host, "rule": "canary_hit", "comm": "canary", "pid": 0, "detail": what[:500],
           "canary_id": a.get("canary_id"), "source_ts": a.get("source_ts"), "lane_ts": a.get("ts")}
    return {"rule": "canary_hit", "source": "deception", "severity": "critical", "pid": 0, "host": host, "comm": "canary",
            "reason": ("Canary touched: " + what)[:200], "event_type": "detection", "customer_id": cust, "raw_json": json.dumps(raw)}


def fields_from_alert(a):
    """None unless a is a lane alert for one of RULES; otherwise the values for RawAlert.create (plain strings)."""
    if not isinstance(a, dict):
        return None
    if a.get("type") == "canary_hit":
        return _canary_fields(a)
    comm = a.get("comm") or ""
    if not isinstance(comm, str) or not comm.startswith("detection:"):
        return None
    rule = comm[len("detection:"):]
    if rule not in RULES:
        return None
    reasons = [r for r in (a.get("reasons") or []) if isinstance(r, str)]
    title = reasons[1] if len(reasons) > 1 else rule
    sev = "medium"
    for r in reasons:
        if r.startswith("severity:") and r[9:].lower() in SEVERITIES:
            sev = r[9:].lower()
    detail = a.get("file") if isinstance(a.get("file"), str) else ""
    proc = detail.split(" (pid ", 1)[0] if " (pid " in detail else ""
    proc = proc or rule
    host = str(a.get("machine_id") or a.get("host") or "localhost")
    pid = a.get("pid")
    pid = pid if isinstance(pid, int) and pid >= 0 else 0
    cust = a.get("customer_id") if isinstance(a.get("customer_id"), str) else ""
    raw = {"customer_id": cust, "machine_id": host, "rule": rule, "comm": proc, "pid": pid,
           "detail": detail[:500], "source_ts": a.get("source_ts"), "lane_ts": a.get("ts")}
    return {"rule": rule, "source": RULES[rule], "severity": sev, "pid": pid, "host": host, "comm": proc,
            "reason": title, "event_type": "detection", "customer_id": cust, "raw_json": json.dumps(raw)}


def make_ingest():
    """Builds the correlator on first use (same import path the engine uses for its inline incident wiring)."""
    import sys
    d = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "alert-engine")
    if d not in sys.path:
        sys.path.insert(0, d)
    from correlator import AlertCorrelator
    from incidents import RawAlert
    from weights import AlertSource, Severity
    corr = AlertCorrelator()

    def ingest(f):
        raw = RawAlert.create(source=AlertSource(f["source"]), severity=Severity(f["severity"]), pid=f["pid"],
                              host=f["host"], comm=f["comm"], reason=f["reason"], event_type=f["event_type"],
                              raw_json=f["raw_json"])
        return corr.ingest(raw)
    return ingest


class IncidentBridge:
    def __init__(self, consumer_factory, ingest_factory, topic="ghost.alerts.v1", dedup_s=60.0, clock=time.time,
                 seen_cap=50000):
        self._factory = consumer_factory
        self._ingest_factory = ingest_factory
        self._ingest = None
        self.topic = topic
        self._dedup_s = dedup_s
        self._clock = clock
        self._seen_cap = seen_cap
        self._recent = {}
        self._seen = collections.OrderedDict()
        self.stats = {"seen": 0, "malformed": 0, "matched": 0, "replayed": 0, "dedup": 0, "ingested": 0,
                      "suppressed": 0, "errors": 0, "kafka_errors": 0, "loop_errors": 0, "retries": 0, "abandoned": 0}
        self._batch_failed = False
        self._retries = 0
        self._max_retries = int(os.environ.get("GHOST_BRIDGE_MAX_RETRIES", "3"))
        self._stop = threading.Event()
        self._thread = None

    def handle(self, raw):
        self.stats["seen"] += 1
        try:
            a = json.loads(raw)
        except (ValueError, TypeError):
            self.stats["malformed"] += 1
            return None
        if isinstance(a, dict) and a.get("suppressed") is True:
            # signed tenant suppression policy: the alert stays stored on the topic, but opens no incident
            self.stats["policy_suppressed"] = self.stats.get("policy_suppressed", 0) + 1
            return None
        f = fields_from_alert(a)
        if f is None:
            return None
        self.stats["matched"] += 1
        rk = (f["host"], f["pid"], a.get("ts"))
        if rk in self._seen:
            self.stats["replayed"] += 1
            return None
        self._seen[rk] = None
        if len(self._seen) > self._seen_cap:
            self._seen.popitem(last=False)
        now = self._clock()
        self._recent = {k: v for k, v in self._recent.items() if now - v < self._dedup_s}
        dk = "%s:%s:%s:%s" % (f["customer_id"], f["host"], f["rule"], f["comm"])
        if dk in self._recent:
            self.stats["dedup"] += 1
            return None
        self._recent[dk] = now
        try:
            if self._ingest is None:
                self._ingest = self._ingest_factory()
            iid = self._ingest(f)
        except Exception as ex:
            self.stats["errors"] += 1
            log.warning("incident bridge: ingest failed for %s: %s", f["rule"], ex)
            # forget this alert so the re-read of the batch (run_once) is not dropped as a replay or a duplicate
            self._seen.pop(rk, None)
            self._recent.pop(dk, None)
            self._batch_failed = True
            return None
        if iid:
            self.stats["ingested"] += 1
            log.info("incident bridge: %s from %s -> incident %s", f["rule"], f["host"], str(iid)[:8])
        else:
            self.stats["suppressed"] += 1
        return iid

    def run_once(self, consumer, timeout=1.0):
        """Handle one batch. The offsets are committed only when every alert was either handled or deliberately dropped: a batch with
        an ingest failure is read again (GHOST_BRIDGE_MAX_RETRIES, default 3), then given up and counted, so an alert is never
        lost silently and one bad alert cannot stall the topic."""
        n = 0
        self._batch_failed = False
        starts = {}
        for m in consumer.consume(200, timeout) or []:
            if m.error():
                self.stats["kafka_errors"] += 1
                continue
            try:
                starts.setdefault((m.topic(), m.partition()), m.offset())
                starts[(m.topic(), m.partition())] = min(starts[(m.topic(), m.partition())], m.offset())
            except Exception:
                pass                                   # a message without offsets cannot be rewound
            self.handle(m.value())
            n += 1
        if self._batch_failed and starts and self._retries < self._max_retries:
            try:
                from confluent_kafka import TopicPartition
            except Exception:
                TopicPartition = lambda t, p, o: (t, p, o)
            try:
                for (t, p), off in starts.items():
                    consumer.seek(TopicPartition(t, p, off))
                self._retries += 1
                self.stats["retries"] += 1
                log.warning("incident bridge: batch had an ingest failure; re-reading it (attempt %d of %d)", self._retries, self._max_retries)
                return n
            except Exception as ex:
                log.error("incident bridge: rewind failed (%s); committing the batch", ex)
        if self._batch_failed:
            self.stats["abandoned"] += 1
            log.error("incident bridge: giving up on alerts that failed to ingest (counted as abandoned)")
        self._retries = 0
        if n:
            consumer.commit(asynchronous=False)
        return n

    def _loop(self):
        consumer = None
        last = time.monotonic()
        log.info("incident bridge started (topic %s)", self.topic)
        while not self._stop.is_set():
            try:
                if consumer is None:
                    consumer = self._factory()
                self.run_once(consumer)
            except Exception as ex:
                self.stats["loop_errors"] += 1
                log.warning("incident bridge: consumer error (%s); reconnecting", ex)
                try:
                    if consumer is not None:
                        consumer.close()
                except Exception:
                    pass
                consumer = None
                self._stop.wait(5.0)
            if time.monotonic() - last >= 60:
                last = time.monotonic()
                log.info("incident bridge stats %s", self.stats)
        try:
            if consumer is not None:
                consumer.close()
        except Exception:
            pass

    def start(self):
        self._thread = threading.Thread(target=self._loop, daemon=True, name="incident-bridge")
        self._thread.start()

    def stop(self):
        self._stop.set()

    @classmethod
    def from_env(cls):
        from confluent_kafka import Consumer
        from alert_publisher import _kafka_sasl
        brokers = os.environ.get("GHOST_BROKERS", "redpanda:9092")
        topic = os.environ.get("GHOST_TOPIC_ALERTS", "ghost.alerts.v1")
        group = os.environ.get("GHOST_TOPIC_BRIDGE_GROUP", "ghost-detection-v1-bridge")

        def factory():
            c = Consumer({**_kafka_sasl(), "bootstrap.servers": brokers, "group.id": group,
                          "auto.offset.reset": "latest", "enable.auto.commit": False, "session.timeout.ms": 30000})
            c.subscribe([topic])
            return c
        return cls(factory, make_ingest, topic)
