"""Event source reading the replicated topics (blueprint: independent consumers).

Two consumers, critical lane first. Offsets are committed when the NEXT fetch
starts, so a crash during processing re-reads the batch (at-least-once) while a
cycle that finished normally is never re-read. Duplicates published by the
gateway's retries are dropped by event_id.
"""
import logging
import os
import time

from ghost_events import Deduper, IdAllocator, decode, event_to_legacy
from seen_journal import event_key

log = logging.getLogger("topic_source")
PARTITION_EOF = -191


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


class TopicSource:
    def __init__(self, consumers, max_batch=500, deduper=None, max_lag=0, lag_check_s=10.0):
        self._consumers = consumers          # [(name, consumer)], priority order
        self._max_batch = max_batch
        self._dedupe = deduper or Deduper()
        self._ids = IdAllocator()
        self._pending = []
        # Load policy: if the STANDARD lane is more than max_lag events behind, jump to the
        # newest events instead of analysing stale noise while attacks wait. Skipped events
        # stay in the topic and in storage. The critical lane is never skipped.
        self._max_lag = max_lag
        self._lag_check_s = lag_check_s
        self._last_lag_check = 0.0
        self.stats = {"events": 0, "duplicates": 0, "malformed": 0, "shed": 0}
        self.on_shed = None      # called as on_shed(lag, total_shed, partition) after every shed; must never break the lane

    @classmethod
    def from_env(cls, group="ghost-detection-v1", offset_reset="latest"):
        from confluent_kafka import Consumer
        brokers = os.environ.get("GHOST_BROKERS", "redpanda:9092")
        reset = os.environ.get("GHOST_TOPIC_OFFSET_RESET", offset_reset)
        topics = [
            ("critical", os.environ.get("GHOST_TOPIC_CRITICAL", "ghost.events.critical.v2")),
            ("standard", os.environ.get("GHOST_TOPIC_STANDARD", "ghost.events.v2")),
        ]
        consumers = []
        for name, topic in topics:
            c = Consumer({**_kafka_sasl(), 
                "bootstrap.servers": brokers,
                "group.id": "%s-%s" % (os.environ.get("GHOST_TOPIC_GROUP", group), name),
                "enable.auto.commit": False,
                "auto.offset.reset": reset,
                # one analysis cycle can take minutes; do not get kicked out of the group
                "max.poll.interval.ms": int(os.environ.get("GHOST_TOPIC_MAX_POLL_MS", "900000")),
            })
            c.subscribe([topic], on_assign=lambda _c, parts, n=name: log.info(
                "topic source %s: assigned partitions %s", n, [p.partition for p in parts]))
            consumers.append((name, c))
        return cls(consumers,
                   max_batch=int(os.environ.get("GHOST_TOPIC_MAX_BATCH", "500")),
                   max_lag=int(os.environ.get("GHOST_TOPIC_MAX_LAG", "20000")))

    def _shed_if_lagging(self, name, c):
        if name != "standard" or not self._max_lag:
            return
        now = time.monotonic()
        if now - self._last_lag_check < self._lag_check_s:
            return
        self._last_lag_check = now
        try:
            from confluent_kafka import TopicPartition
            for tp in c.assignment():
                pos = c.position([tp])[0].offset
                if pos < 0:
                    continue                      # nothing consumed yet
                _lo, hi = c.get_watermark_offsets(tp, cached=False)
                lag = hi - pos
                if lag > self._max_lag:
                    end = TopicPartition(tp.topic, tp.partition, hi)
                    c.seek(end)
                    c.commit(offsets=[end], asynchronous=False)
                    self.stats["shed"] += lag
                    if self.on_shed is not None:
                        try:
                            self.on_shed(lag, self.stats["shed"], tp.partition)
                        except Exception as _e:
                            log.error("on_shed hook failed: %s", _e)
                    log.warning("standard lane %d events behind (limit %d): skipped to newest; "
                                "skipped events remain in storage (total shed %d)",
                                lag, self._max_lag, self.stats["shed"])
        except Exception as e:
            log.error("lag check failed: %s", e)

    def _commit_previous(self):
        for c in self._pending:
            try:
                c.commit(asynchronous=False)
            except Exception as e:
                log.error("offset commit failed: %s", e)
        self._pending = []

    def fetch_events(self, timeout=0.5):
        """Return decoded, de-duplicated protobuf events (critical lane first)."""
        self._commit_previous()
        # lag check runs for every lane BEFORE reading, so a busy critical lane that fills
        # the batch cannot starve the standard lane of its check
        for name, c in self._consumers:
            self._shed_if_lagging(name, c)
        out, remaining = [], self._max_batch
        for i, (_name, c) in enumerate(self._consumers):
            if remaining <= 0:
                break
            msgs = c.consume(num_messages=remaining, timeout=0.05 if i == 0 else timeout)
            got = False
            for m in msgs:
                if m.error():
                    if m.error().code() != PARTITION_EOF:
                        log.error("consumer error: %s", m.error())
                    continue
                got = True
                ev = decode(m.value())
                if ev is None:
                    self.stats["malformed"] += 1
                    continue
                if self._dedupe.seen_before(event_key(ev)):
                    self.stats["duplicates"] += 1
                    continue
                out.append(ev)
            if got:
                self._pending.append(c)
            remaining -= len(msgs)
        self.stats["events"] += len(out)
        return out

    def fetch(self, timeout=0.5):
        """Detector-shaped events (the shape the polling path returns)."""
        return [event_to_legacy(ev, self._ids.next()) for ev in self.fetch_events(timeout)]

    def close(self):
        for _name, c in self._consumers:
            try:
                c.close()
            except Exception:
                pass
