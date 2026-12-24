"""Deception alert relay: keeps the honeypot and the canary away from the shared alert topic.

The canary and the SSH honeypot are the most exposed services in the platform. They publish alerts with their own broker
account, which may write ONLY to ghost.alerts.deception.v1. This relay is the only writer that moves those alerts into the
shared topic ghost.alerts.v1, and it rewrites every alert so that it belongs to the single tenant this deployment serves
(GHOST_RELAY_TENANT). A compromised honeypot can therefore raise noise for its own tenant, but it cannot plant alerts in
another tenant's console, and it cannot reuse the id of a genuine alert to overwrite or suppress it.

Offsets are committed only after the broker has acknowledged the republished alert. Input that is not a JSON object, or is
larger than 64 KiB, is counted and dropped. While the destination is unreachable the relay waits and retries; the source
topic keeps the alerts for seven days.
"""
import hashlib
import json
import logging
import os
import re
import signal
import sys
import time

log = logging.getLogger("deception_relay")
MAX_BYTES = 65536
TENANT_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def _kafka_sasl():
    """Optional SASL/SCRAM client settings: GHOST_KAFKA_SASL_USER + GHOST_KAFKA_SASL_PASS_FILE (password read from the file)."""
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


def check_config(tenant, src, dst):
    if not tenant or not TENANT_RE.match(tenant):
        raise ValueError("GHOST_RELAY_TENANT must be set to one tenant id (letters, digits, . _ -)")
    if not src or not dst or src == dst:
        raise ValueError("source and destination topics must be set and different")


def stamp(raw, tenant):
    """Return (bytes, None) for an alert that belongs to `tenant`, or (None, reason) when the input must be dropped."""
    if raw is None or len(raw) > MAX_BYTES:
        return None, "too_large"
    try:
        alert = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        return None, "not_json"
    if not isinstance(alert, dict):
        return None, "not_object"
    claimed = alert.get("customer_id")
    if claimed not in (None, "", tenant):
        alert["relay_claimed_customer_id"] = str(claimed)[:128]
    original = str(alert.get("alert_id") or "")
    if not original:
        original = hashlib.sha1(json.dumps(alert, sort_keys=True, default=str).encode(), usedforsecurity=False).hexdigest()
    alert["customer_id"] = tenant
    alert["relayed_by"] = "deception-relay"
    alert["alert_id"] = "dcp-" + hashlib.sha1((tenant + "|" + original).encode(), usedforsecurity=False).hexdigest()[:16]
    return json.dumps(alert, separators=(",", ":"), default=str).encode(), None


def deliver(produce, key, value, stop, sleep=time.sleep, max_wait=10.0):
    """Call produce(key, value) until the broker acknowledges (True). Returns False only when asked to stop first."""
    wait = 0.5
    while not stop:
        try:
            if produce(key, value):
                return True
        except Exception as e:
            log.error("republish failed: %s", e)
        sleep(wait)
        wait = min(wait * 2, max_wait)
    return False


def handle(raw, tenant, produce, stats, stop, sleep=time.sleep):
    """True when the message is finished (relayed or dropped) and its offset may be committed."""
    out, why = stamp(raw, tenant)
    if out is None:
        stats["dropped_" + why] = stats.get("dropped_" + why, 0) + 1
        log.warning("dropped a deception alert: %s", why)
        return True
    if deliver(produce, tenant.encode(), out, stop, sleep):
        stats["relayed"] = stats.get("relayed", 0) + 1
        return True
    return False


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    tenant = os.environ.get("GHOST_RELAY_TENANT", "")
    src = os.environ.get("GHOST_RELAY_SRC", "ghost.alerts.deception.v1")
    dst = os.environ.get("GHOST_RELAY_DST", "ghost.alerts.v1")
    try:
        check_config(tenant, src, dst)
    except ValueError as e:
        log.error("%s", e)
        sys.exit(2)
    from confluent_kafka import Consumer, Producer
    brokers = os.environ.get("GHOST_BROKERS", "redpanda:9092")
    c = Consumer({**_kafka_sasl(), "bootstrap.servers": brokers,
                  "group.id": os.environ.get("GHOST_RELAY_GROUP", "ghost-deception-relay-v1"), "enable.auto.commit": False,
                  "auto.offset.reset": "earliest", "max.poll.interval.ms": 900000})
    p = Producer({**_kafka_sasl(), "bootstrap.servers": brokers, "acks": "all", "enable.idempotence": True,
                  "message.timeout.ms": 15000})
    c.subscribe([src])

    def produce(key, value):
        res = []
        p.produce(dst, value=value, key=key, on_delivery=lambda err, _m: res.append(err))
        p.flush(15)
        if not res:
            return False
        if res[0] is not None:
            log.error("broker refused the republish: %s", res[0])
            return False
        return True

    stats, stop = {}, []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    alive = os.environ.get("GHOST_RELAY_ALIVE", "/tmp/relay.alive")
    log.info("deception relay started: %s -> %s, every alert stamped as tenant %s", src, dst, tenant)
    last = time.monotonic()
    try:
        while not stop:
            try:
                with open(alive, "w") as fh:
                    fh.write(str(time.time()))
            except OSError:
                pass
            m = c.poll(1.0)
            if m is not None and not m.error():
                if handle(m.value(), tenant, produce, stats, stop):
                    c.commit(message=m, asynchronous=False)
            elif m is not None:
                log.warning("consumer error: %s", m.error())
            if time.monotonic() - last >= 30:
                last = time.monotonic()
                log.info("stats %s", stats)
    finally:
        c.close()


if __name__ == "__main__":
    main()
