"""Event source reading the replicated topics (blueprint: independent consumers).

Two consumers, critical lane first. Offsets are committed when the NEXT fetch
starts, so a crash during processing re-reads the batch (at-least-once) while a
cycle that finished normally is never re-read. Duplicates published by the
gateway's retries are dropped by event_id.
"""
import logging
import os

from ghost_events import Deduper, IdAllocator, decode, event_to_legacy

log = logging.getLogger("topic_source")
PARTITION_EOF = -191


class TopicSource:
    def __init__(self, consumers, max_batch=500, deduper=None):
        self._consumers = consumers          # [(name, consumer)], priority order
        self._max_batch = max_batch
        self._dedupe = deduper or Deduper()
        self._ids = IdAllocator()
        self._pending = []
        self.stats = {"events": 0, "duplicates": 0, "malformed": 0}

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
            c = Consumer({
                "bootstrap.servers": brokers,
                "group.id": "%s-%s" % (os.environ.get("GHOST_TOPIC_GROUP", group), name),
                "enable.auto.commit": False,
                "auto.offset.reset": reset,
            })
            c.subscribe([topic], on_assign=lambda _c, parts, n=name: log.info(
                "topic source %s: assigned partitions %s", n, [p.partition for p in parts]))
            consumers.append((name, c))
        return cls(consumers, max_batch=int(os.environ.get("GHOST_TOPIC_MAX_BATCH", "500")))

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
                if self._dedupe.seen_before(ev.event_id):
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
