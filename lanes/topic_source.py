"""Event source reading the replicated topics (blueprint: independent consumers).

Two consumers, critical lane first. Offsets are committed when the NEXT fetch
starts, so a crash during processing re-reads the batch (at-least-once) while a
cycle that finished normally is never re-read. A cycle that FAILED inside the running process calls cycle_failed():
the batch is read again from its first offset (bounded: GHOST_TOPIC_MAX_RETRIES, default 3, then it is skipped and
counted as abandoned, so one poison batch cannot stall the lane forever). Duplicates published by the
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
        self._batch_keys = []            # dedupe keys of the batch in flight (forgotten when the batch is re-read)
        self._batch_start = []           # [(consumer, topic, partition, first offset)] of the batch in flight
        self._retries = 0
        self._max_retries = int(os.environ.get("GHOST_TOPIC_MAX_RETRIES", "3"))
        # Load policy: if the STANDARD lane is more than max_lag events behind, jump to the
        # newest events instead of analysing stale noise while attacks wait. Skipped events
        # stay in the topic and in storage. The critical lane is never skipped.
        self._max_lag = max_lag
        self._lag_check_s = lag_check_s
        self._last_lag_check = 0.0
        self.stats = {"events": 0, "duplicates": 0, "malformed": 0, "shed": 0, "rewinds": 0, "abandoned": 0}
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
        self._batch_keys, self._batch_start, self._retries = [], [], 0

    def cycle_failed(self):
        """The analysis of the batch just returned raised. Go back to the first offset of every partition read, forget the
        batch's dedupe keys so the re-read events are accepted, and do NOT commit. After GHOST_TOPIC_MAX_RETRIES failed
        attempts the batch is given up (counted, logged) and the lane moves on."""
        if not self._pending:
            return
        self._retries += 1
        if self._retries > self._max_retries:
            self.stats["abandoned"] += len(self._batch_keys)
            log.error("batch failed %d times: skipping %d events (offsets will be committed)", self._retries - 1, len(self._batch_keys))
            self._retries = self._max_retries      # the next fetch commits and resets
            return
        try:
            from confluent_kafka import TopicPartition
        except Exception:                                # tests use plain tuples
            TopicPartition = lambda t, p, o: (t, p, o)
        for c, topic, part, off in self._batch_start:
            try:
                c.seek(TopicPartition(topic, part, off))
            except Exception as e:
                log.error("rewind of %s[%s] to %s failed: %s", topic, part, off, e)
        for k in self._batch_keys:
            self._dedupe.forget(k)
        self.stats["rewinds"] += 1
        self._batch_keys, self._batch_start = [], []
        self._pending = []                                # nothing to commit: the batch will be read again
        log.warning("analysis cycle failed: re-reading the batch (attempt %d of %d)", self._retries, self._max_retries)

    def fetch_events(self, timeout=0.5):
        """Return decoded, de-duplicated protobuf events (critical lane first)."""
        if not (self._pending == [] and self._retries):   # right after a rewind keep the retry count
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
                self._note_offset(c, m)
                ev = decode(m.value())
                if ev is None:
                    self.stats["malformed"] += 1
                    continue
                if self._dedupe.seen_before(event_key(ev)):
                    self.stats["duplicates"] += 1
                    continue
                self._batch_keys.append(event_key(ev))
                out.append(ev)
            if got:
                self._pending.append(c)
            remaining -= len(msgs)
        self.stats["events"] += len(out)
        return out

    def _note_offset(self, c, m):
        """Remember the lowest offset read per partition in this batch (the rewind target)."""
        try:
            t, p, o = m.topic(), m.partition(), m.offset()
        except Exception:
            return
        for i, (cc, tt, pp, oo) in enumerate(self._batch_start):
            if cc is c and tt == t and pp == p:
                if o < oo:
                    self._batch_start[i] = (cc, tt, pp, o)
                return
        self._batch_start.append((c, t, p, o))

    def fetch(self, timeout=0.5):
        """Detector-shaped events (the shape the polling path returns)."""
        return [event_to_legacy(ev, self._ids.next()) for ev in self.fetch_events(timeout)]

    def close(self):
        for _name, c in self._consumers:
            try:
                c.close()
            except Exception:
                pass
