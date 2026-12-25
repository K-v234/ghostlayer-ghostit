#!/usr/bin/env python3
"""Storage lane: replicated topics -> existing pipeline ingest.

An independent consumer group that keeps the pipeline store (dashboard, window
queries, auth/file supplemental queries) fed while detection reads the topics
directly. It is retired when ClickHouse replaces the store.
The pipeline has no ack frame: "forwarded" means "written to its socket". On a
forwarding failure the process exits and the uncommitted batch is read again.
"""
import json
import logging
import os
import liveness
import signal
import socket
import sys
import time
from collections import defaultdict

from alert_forwarder import AlertForwarder
from ghost_events import to_pipeline_event
from topic_source import TopicSource
from supplemental_sink import supplemental_needs

log = logging.getLogger("storage_lane")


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


def load_tenant_keys(path):
    with open(path) as f:
        keys = json.load(f)
    out = {}
    for key, tenant in keys.items():
        out.setdefault(tenant, key)
    return out


class Forwarder:
    """One short connection per batch: key line, then one JSON array line."""

    def __init__(self, host, port, keys_path, max_batch=500):
        self.host, self.port, self.keys_path, self.max_batch = host, port, keys_path, max_batch

    def send(self, tenant, events):
        key = load_tenant_keys(self.keys_path).get(tenant)
        if key is None:
            return False
        for i in range(0, len(events), self.max_batch):
            line = json.dumps(events[i:i + self.max_batch], separators=(",", ":"))
            with socket.create_connection((self.host, self.port), timeout=5) as s:
                s.sendall((key + "\n" + line + "\n").encode())
        return True


SUPPLEMENTAL_PREFIXES = ("/tmp/", "/dev/shm/")


def pipeline_needs(d, min_score=None):
    """Which events the old pipeline's in-memory store still has a reader for (everything else is in ClickHouse/Parquet):
    alerts (old dashboard /alerts), events the causal engine polls (score >= its MIN_SCORE of 40), and the /tmp and
    /dev/shm file opens the detection supplemental poller reads. Same test as the pipeline's /events/file-opens."""
    if os.environ.get("GHOST_STORE_FORWARD", "needed") == "all":
        return True
    if d.get("alert"):
        return True
    ms = int(os.environ.get("GHOST_STORE_FORWARD_MIN_SCORE", "40")) if min_score is None else min_score
    try:
        if (d.get("score") or 0) >= ms:
            return True
    except TypeError:
        return True
    if d.get("type") == "open" or d.get("event_type") == "open":
        return (d.get("file") or d.get("path") or "").startswith(SUPPLEMENTAL_PREFIXES)
    return False


def process_once(src, fwd, stats):
    """One fetch+forward step. Raises OSError/ValueError when forwarding fails."""
    by_tenant = defaultdict(list)
    for ev in src.fetch_events():
        try:  # WI-PL-02: one event that cannot be converted must not crash the lane and be re-read forever
            d = to_pipeline_event(ev)
            d["_archived"] = True  # persisted by the archive writer; the pipeline may keep it in its hot buffer only
            needed = supplemental_needs(d) if os.environ.get("GHOST_STORE_SINK", "tcp") == "topic" else pipeline_needs(d)
        except Exception as e:  # noqa: BLE001 - isolation is the point; counted and logged, never silent
            stats["poison"] = stats.get("poison", 0) + 1
            log.error("skipping an event that failed conversion (%s: %s) event_id=%r", type(e).__name__, e, getattr(ev, "event_id", None))
            continue
        if not needed:
            stats["filtered"] = stats.get("filtered", 0) + 1
            continue
        by_tenant[ev.tenant_id].append(d)
    for tenant, events in by_tenant.items():
        if fwd.send(tenant, events):
            stats["forwarded"] += len(events)
        else:
            stats["no_key"] += len(events)
            log.error("no API key registered for tenant %r; %d events dropped", tenant, len(events))


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [storage-lane] %(message)s")
    src = TopicSource.from_env(group="ghost-store-v1", offset_reset="earliest")
    if os.environ.get("GHOST_STORE_SINK", "tcp") == "topic":
        from supplemental_sink import TopicSink
        fwd = TopicSink.from_env()
        ac = alerts = None
        log.info("storage lane sink: supplemental topic (the old pipeline is not used)")
    else:
        fwd = Forwarder(os.environ.get("GHOST_BR_PIPELINE_HOST", "pipeline"),
                        int(os.environ.get("GHOST_BR_PIPELINE_PORT", "9000")),
                        os.environ.get("GHOST_API_KEYS_PATH", "/etc/ghostit/secrets/api_keys.json"))
        from confluent_kafka import Consumer
        ac = Consumer({**_kafka_sasl(), "bootstrap.servers": os.environ.get("GHOST_BROKERS", "redpanda:9092"),
                       "group.id": "ghost-alerts-store-v1", "enable.auto.commit": False,
                       "auto.offset.reset": "earliest", "max.poll.interval.ms": 900000})
        ac.subscribe([os.environ.get("GHOST_TOPIC_ALERTS", "ghost.alerts.v1")])
        alerts = AlertForwarder(ac, fwd, os.environ.get("GHOST_ALERT_FALLBACK_TENANT", "customer-test-001"))
    stop = {"flag": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(flag=True))
    signal.signal(signal.SIGINT, lambda *_: stop.update(flag=True))
    stats = {"forwarded": 0, "no_key": 0, "filtered": 0}
    last, last_log = 0, time.time()
    log.info("storage lane running")
    try:
        while not stop["flag"]:
            liveness.beat()
            try:
                (alerts.step(timeout=0.005) if alerts is not None else None)  # alerts first (5 ms poll: an empty 0.2 s poll capped the lane at ~5 loops/s): they are few and must never wait behind telemetry
                process_once(src, fwd, stats)
            except (OSError, ValueError) as e:
                log.error("forward failed (%s); exiting so the batch is read again", e)
                src.close()
                time.sleep(3)
                sys.exit(1)
            sig = stats["forwarded"] + stats["no_key"]
            if sig != last and time.time() - last_log >= 10:
                last, last_log = sig, time.time()
                log.info("stats forwarded=%d filtered=%d dropped_no_key=%d poison=%d duplicates=%d malformed=%d",
                         stats["forwarded"], stats["filtered"], stats["no_key"], stats.get("poison", 0), src.stats["duplicates"], src.stats["malformed"])
    finally:
        src.close()
        if ac is not None:
            ac.close()


if __name__ == "__main__":
    main()
