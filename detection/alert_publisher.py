"""Alert publisher: detections -> replicated topic (blueprint: publish typed signals asynchronously).

publish() never blocks on the network. A failed produce or a failed delivery goes to a bounded on-disk spool
and is retried by service(); the only way an alert is lost is a full spool, which is counted and logged at ERROR.
"""
import hashlib
import json
import logging
import os
import threading
import time

try:                     # optional: this file is also mounted alone into the canary, honeypot and ransom containers, where alert_evidence.py is absent
    from . import alert_evidence as _evidence
except ImportError:
    try:
        import alert_evidence as _evidence
    except ImportError:
        _evidence = None

log = logging.getLogger("alert_publisher")


def _kafka_sasl():
    """Optional SASL/SCRAM client settings: GHOST_KAFKA_SASL_USER + GHOST_KAFKA_SASL_PASS_FILE (password read from the file).
    Empty when unset, so behaviour is unchanged until credentials are configured."""
    user = os.environ.get("GHOST_KAFKA_SASL_USER")
    if not user:
        return {}
    with open(os.environ["GHOST_KAFKA_SASL_PASS_FILE"]) as fh:
        pw = fh.read().strip()
    ca = os.environ.get("GHOST_KAFKA_CA_FILE")
    conf = {"security.protocol": "SASL_SSL" if ca else "SASL_PLAINTEXT", "sasl.mechanism": "SCRAM-SHA-256",
            "sasl.username": user, "sasl.password": pw}
    if ca:
        conf["ssl.ca.location"] = ca
    return conf


def alert_id(alert):
    raw = "|".join(str(alert.get(k, "")) for k in ("comm", "machine_id", "customer_id", "pid", "source_ts", "file"))
    return hashlib.sha1(raw.encode(), usedforsecurity=False).hexdigest()[:20]


class AlertPublisher:
    def __init__(self, producer_factory, topic, spool_path, spool_cap_bytes=50 * 1024 * 1024,
                 retry_every_s=5.0, clock=time.monotonic, retry_flush_s=10.0):
        self._factory, self._topic, self._spool = producer_factory, topic, spool_path
        self._cap, self._retry_every, self._clock = spool_cap_bytes, retry_every_s, clock
        self._retry_flush_s = retry_flush_s
        self._producer = None
        self._suppression = None
        self._lock = threading.Lock()
        self._last_retry = -1e9
        self.stats = {"published": 0, "delivered": 0, "delivery_errors": 0, "spooled": 0,
                      "spool_dropped": 0, "retried": 0}

    @classmethod
    def from_env(cls):
        brokers = os.environ.get("GHOST_BROKERS", "redpanda:9092")

        def factory():
            from confluent_kafka import Producer
            return Producer({**_kafka_sasl(), "bootstrap.servers": brokers, "acks": "all", "enable.idempotence": True,
                             "linger.ms": 5, "message.timeout.ms": 30000,
                             "queue.buffering.max.messages": 100000})
        return cls(factory, os.environ.get("GHOST_TOPIC_ALERTS", "ghost.alerts.v1"),
                   os.environ.get("GHOST_ALERT_SPOOL", "/data/ghost_alert_spool.jsonl"),
                   int(os.environ.get("GHOST_ALERT_SPOOL_MAX", str(50 * 1024 * 1024))))

    def set_suppression(self, policy):
        """Optional signed tenant suppression policy (detection/suppression.py). It only marks alerts; nothing is dropped."""
        self._suppression = policy

    def publish(self, alert):
        alert = dict(alert)
        findings = alert.pop("_findings", None)      # internal hand-over, never published
        if findings and _evidence is not None and _evidence.enabled():
            _evidence.attach(alert, findings)
        if self._suppression is not None:
            alert = self._suppression.apply(alert)
        alert.setdefault("alert_id", alert_id(alert))
        value = json.dumps(alert, separators=(",", ":"), default=str)
        self._produce(alert.get("customer_id") or "", value)

    def _produce(self, key, value):
        try:
            if self._producer is None:
                self._producer = self._factory()
            self._producer.produce(self._topic, value=value.encode(), key=key.encode(),
                                   on_delivery=lambda err, _m, k=key, v=value: self._delivered(err, k, v))
            self.stats["published"] += 1
        except Exception as e:
            log.error("alert produce failed (%s): spooling", e)
            self._producer = None if not isinstance(e, BufferError) else self._producer
            self._to_spool(key, value)

    def _delivered(self, err, key, value):
        if err:
            self.stats["delivery_errors"] += 1
            log.error("alert delivery failed (%s): spooling", err)
            self._to_spool(key, value)
        else:
            self.stats["delivered"] += 1

    def _to_spool(self, key, value):
        with self._lock:
            try:
                size = os.path.getsize(self._spool) if os.path.exists(self._spool) else 0
                if size >= self._cap:
                    self.stats["spool_dropped"] += 1
                    log.error("ALERT LOST: spool full (%d bytes): %s", size, value[:300])
                    return
                with open(self._spool, "a", encoding="utf-8") as f:
                    f.write(json.dumps({"k": key, "v": value}) + "\n")
                    f.flush()
                    os.fsync(f.fileno())
                self.stats["spooled"] += 1
            except OSError as e:
                self.stats["spool_dropped"] += 1
                log.error("ALERT LOST: spool unwritable (%s): %s", e, value[:300])

    def service(self):
        """Run delivery callbacks and retry the spool. Safe to call often; never raises."""
        try:
            if self._producer is not None:
                self._producer.poll(0)
            now = self._clock()
            if now - self._last_retry < self._retry_every:
                return
            self._last_retry = now
            self._retry_spool()
        except Exception as e:
            log.error("alert service error: %s", e)

    def _retry_spool(self):
        retry = self._spool + ".retry"
        with self._lock:
            if os.path.exists(self._spool) and not os.path.exists(retry):
                os.replace(self._spool, retry)
        if not os.path.exists(retry):
            return
        with open(retry, encoding="utf-8") as f:
            lines = f.read().splitlines()
        # The retry file is deleted only after the broker has CONFIRMED every line. Anything not confirmed in time (or that could not be
        # queued) goes back to the spool, which is synced to disk, before the retry file is removed: a crash in between can only
        # duplicate an alert (its id is stable, so downstream drops the copy), never lose one.
        pending = {}
        for i, line in enumerate(lines):
            try:
                rec = json.loads(line)
                k, v = rec["k"], rec["v"]
            except (ValueError, KeyError, TypeError):
                log.error("corrupt spool line skipped: %s", line[:200]); continue
            self.stats["retried"] += 1
            pending[i] = (k, v)
            try:
                if self._producer is None:
                    self._producer = self._factory()
                self._producer.produce(self._topic, value=v.encode(), key=k.encode(),
                                       on_delivery=lambda err, _m, i=i: None if err else pending.pop(i, None))
                self.stats["published"] += 1
            except Exception as e:
                log.error("spool retry produce failed (%s): kept", e)
                self._producer = None if not isinstance(e, BufferError) else self._producer
        try:
            if self._producer is not None:
                self._producer.flush(self._retry_flush_s)
        except Exception as e:
            log.error("spool retry flush failed (%s)", e)
        dropped_before = self.stats["spool_dropped"]
        for k, v in list(pending.values()):
            self._to_spool(k, v)
        if self.stats["spool_dropped"] != dropped_before:
            log.error("spool full while returning unconfirmed alerts: keeping %s for the next retry", retry)
            return
        os.remove(retry)

    def flush(self, timeout=10):
        if self._producer is not None:
            self._producer.flush(timeout)

    def stats_line(self):
        return " ".join("%s=%d" % kv for kv in self.stats.items())


# ---- telemetry shedding must be visible (blueprint: never silently drop) ----
_SHED_STATE = {"last": 0.0, "pending": 0}


def shed_alert(lag, total, partition, now=None, min_interval=60.0, tenant=None):
    """Alert dict for a standard-lane shed, at most one per min_interval; lag in between is accumulated."""
    import os as _os, time as _t
    now = _t.time() if now is None else now
    _SHED_STATE["pending"] += int(lag)
    if now - _SHED_STATE["last"] < min_interval:
        return None
    n = _SHED_STATE["pending"]
    _SHED_STATE["last"], _SHED_STATE["pending"] = now, 0
    cust = tenant if tenant is not None else _os.environ.get("GHOST_TENANT_ID", "")
    return {
        "ts": int(now * 1e9), "pid": -1, "ppid": -1, "uid": -1, "gid": -1, "source_ts": None,
        "machine_id": "detection", "customer_id": cust or "",
        "comm": "detection:TELEMETRY_SHED", "type": "detection", "score": 100, "alert": True,
        "reasons": ["TELEMETRY_SHED", "detection fell behind the standard lane", "confidence:100"],
        "file": "Detection fell behind: %d standard-lane events were not analysed (total %d, partition %d). "
                "They remain in storage; critical events are never skipped." % (n, total, partition),
        "daddr": None, "dport": None,
    }


def cross_entity_alert(raw, now=None, tenant=None):
    """Durable-path alert for a coordinated cross-entity spike. The auditor's dict spans entities and has no
    machine or customer identity, so it is stamped like the shed alert (platform-level)."""
    import os as _os, time as _t
    now = _t.time() if now is None else now
    cust = tenant if tenant is not None else _os.environ.get("GHOST_TENANT_ID", "")
    desc = str(raw.get("description") or "Coordinated anomaly across entities")
    ents = [str(x) for x in (raw.get("entities") or [])][:10]
    return {
        "ts": int(now * 1e9), "pid": -1, "ppid": -1, "uid": -1, "gid": -1, "source_ts": int(now * 1e9),
        "machine_id": "detection", "customer_id": cust or "",
        "comm": "detection:CROSS_ENTITY_SPIKE", "type": "detection", "score": 100, "alert": True,
        "reasons": ["CROSS_ENTITY_SPIKE", "spiking:%s/%s" % (raw.get("spiking"), raw.get("total")), "confidence:100"],
        "file": desc + ((" Entities: " + ", ".join(ents)) if ents else ""),
        "daddr": None, "dport": None,
    }
