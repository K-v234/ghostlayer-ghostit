"""Ransomware lane: a dedicated consumer that never sheds load.

The detection engine skips standard-lane events when it falls behind, which blinds any per-event detector
living inside it. This lane has its own consumer group, reads only write/rename events, runs the O(1)
EventRansomwareDetector, and publishes alerts through the same durable AlertPublisher path.
"""
import logging
import os
import signal
import time

try:
    from detectors.ransomware_event_detector import EventRansomwareDetector
except ImportError:  # flat layout inside the lane image
    from ransomware_event_detector import EventRansomwareDetector

log = logging.getLogger("ransomware_lane")

WRITE_TYPES = {"write", "file_write", "rename", "file_rename"}
RULE_ID = "C15_EVT_RANSOMWARE"


def build_alert(rw, e, now=None):
    """Alert dict in the same shape as the other standalone alerts (see alert_publisher.shed_alert)."""
    now = time.time() if now is None else now
    title = "Ransomware pattern: %d files renamed with a new extension in %ss" % (rw.files, rw.window_sec)
    sample = ", ".join(str(s) for s in (list(rw.sample_files or [])[:5]))
    ext = rw.appended_extension or ""
    detail = "%s (pid %s) %s. Appended extension: %s. Known ransomware extension: %s. Samples: %s" % (
        rw.comm, rw.pid, title, ext or "-", "yes" if rw.known_extension else "no", sample or "-")
    return {
        "ts": int(now * 1e9), "pid": int(rw.pid) if rw.pid is not None else -1, "ppid": -1, "uid": -1, "gid": -1,
        "source_ts": e.get("ts"),
        "machine_id": e.get("machine_id") or e.get("host") or "",
        "customer_id": e.get("customer_id") or "",
        "comm": "detection:" + RULE_ID, "type": "detection", "score": 100, "alert": True,
        "reasons": [RULE_ID, title, "confidence:95", "severity:%s" % rw.severity],
        "file": detail, "daddr": None, "dport": None,
    }


def handle(e, det, publish, now=None):
    """One event in; returns the alert dict if one was published."""
    if e.get("type") not in WRITE_TYPES:
        return None
    rw = det.check_event(e, now=now)
    if rw is None:
        return None
    a = build_alert(rw, e, now)
    publish(a)
    return a


def _imp():
    try:
        from lanes.topic_source import TopicSource
        from lanes.ghost_events import to_pipeline_event
    except ImportError:
        from topic_source import TopicSource
        from ghost_events import to_pipeline_event
    try:
        from detection.alert_publisher import AlertPublisher
    except ImportError:
        from alert_publisher import AlertPublisher
    return TopicSource, to_pipeline_event, AlertPublisher


def main():
    logging.basicConfig(level=os.environ.get("GHOST_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    os.environ.setdefault("GHOST_TOPIC_MAX_LAG", "0")      # this lane never sheds
    TopicSource, to_pipeline_event, AlertPublisher = _imp()
    source = TopicSource.from_env(group="ghost-ransom-v1", offset_reset="latest")
    pub = AlertPublisher.from_env()
    det = EventRansomwareDetector()
    stop = {"v": False}
    for sg in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sg, lambda *_: stop.__setitem__("v", True))
    seen = hits = 0
    last = time.time()
    log.info("ransomware lane started")
    while not stop["v"]:
        evs = source.fetch_events()
        if not evs:
            time.sleep(0.2)
        for ev in evs or []:
            try:
                d = to_pipeline_event(ev)
                if not d:
                    continue
                if not d.get("customer_id"):
                    d["customer_id"] = getattr(ev, "tenant_id", "") or ""
                if not d.get("machine_id"):
                    d["machine_id"] = getattr(ev, "endpoint_id", "") or ""
                seen += 1
                if handle(d, det, pub.publish):
                    hits += 1
            except Exception:
                log.exception("event handling failed")
        try:
            pub.service()
        except Exception:
            log.exception("alert publisher service failed")
        if time.time() - last >= 60:
            log.info("ransomware lane: events=%d alerts=%d", seen, hits)
            last = time.time()
    log.info("ransomware lane stopping")
    try:
        source.close()   # leave the consumer groups cleanly so a restart does not wait for the stale member
    except Exception:
        log.exception("closing consumers failed")


if __name__ == "__main__":
    main()
