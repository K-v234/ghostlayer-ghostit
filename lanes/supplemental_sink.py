"""Storage lane sink for the events the detection supplemental reader needs: file opens under /tmp and /dev/shm.
Replaces the TCP forward into the old pipeline. At-least-once: a batch is only acknowledged when the broker confirmed
every record (acks=all, idempotent producer); otherwise OSError is raised so the lane re-reads the batch."""
import json
import os

SUPPLEMENTAL_PREFIXES = ("/tmp/", "/dev/shm/")


def supplemental_needs(d):
    """True for a file open under /tmp or /dev/shm (same test as the pipeline's /events/file-opens)."""
    if d.get("type") != "open" and d.get("event_type") != "open":
        return False
    return (d.get("file") or d.get("path") or "").startswith(SUPPLEMENTAL_PREFIXES)


class TopicSink:
    def __init__(self, producer, topic, flush_s=10.0):
        self.producer, self.topic, self.flush_s = producer, topic, float(flush_s)
        self.stats = {"sent": 0, "errors": 0}

    def send(self, tenant, events):
        errors = []

        def _cb(err, msg):
            if err is not None:
                errors.append(str(err))

        for e in events:
            key = str(e.get("machine_id") or e.get("host") or tenant or "").encode()
            self.producer.produce(self.topic, key=key, value=json.dumps(e, separators=(",", ":")).encode(), on_delivery=_cb)
            self.producer.poll(0)
        left = self.producer.flush(self.flush_s)
        if errors or left:
            self.stats["errors"] += len(errors) or left
            raise OSError("supplemental topic did not confirm %d record(s): %s" % (len(errors) or left, (errors or ["timeout"])[0]))
        self.stats["sent"] += len(events)
        return True

    @classmethod
    def from_env(cls):
        from confluent_kafka import Producer
        from storage_lane import _kafka_sasl
        conf = {**_kafka_sasl(), "bootstrap.servers": os.environ.get("GHOST_BROKERS", "redpanda:9092"),
                "acks": "all", "enable.idempotence": True, "linger.ms": 20}
        return cls(Producer(conf), os.environ.get("GHOST_TOPIC_SUPPLEMENTAL", "ghost.events.supplemental.v1"))
