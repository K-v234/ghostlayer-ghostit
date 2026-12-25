"""Ransomware lane: a dedicated consumer that never sheds load.

The detection engine skips standard-lane events when it falls behind, which blinds any per-event detector
living inside it. This lane has its own consumer group, reads only write/rename events, runs the O(1)
EventRansomwareDetector, and publishes alerts through the same durable AlertPublisher path.
"""
import logging
import os
import liveness
import signal
import time

try:
    from detectors.ransomware_event_detector import EventRansomwareDetector
except ImportError:  # flat layout inside the lane image
    from ransomware_event_detector import EventRansomwareDetector

try:
    from detectors.exfiltration_detector import ExfiltrationDetector, FILE_TYPES as EXFIL_TYPES
except ImportError:  # flat layout inside the lane image
    from exfiltration_detector import ExfiltrationDetector, FILE_TYPES as EXFIL_TYPES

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


def with_entropy(d, ev, to_legacy):
    """to_pipeline_event keeps only an allow-list of fields (shared with the archive writers and the Parquet schema), and the
    agent-measured file entropy is not on it. Carry just that one value across, as a finite number in 0..8, or not at all."""
    try:
        v = to_legacy(ev, 0).get("entropy")
    except Exception:
        return d
    if isinstance(v, (int, float)) and not isinstance(v, bool) and v == v and 0.0 <= v <= 8.0:
        d["entropy"] = float(v)
    return d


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


EXFIL_RULE = "C20_EXFILTRATION"


def build_exfil_alert(xf, e, now=None):
    """C20 alert in the same shape and wording the detection engine used for it."""
    now = time.time() if now is None else now
    n = len(xf.sample_files or [])
    shown = "%d%s" % (n, "+" if n >= 10 else "")
    sensitive_hit = xf.severity == "critical"
    if sensitive_hit:
        title = "Sensitive file access: %s sensitive files in %ss" % (shown, xf.window_sec)
    else:
        title = "Bulk file access: %d distinct files in %ss" % (xf.distinct_files, xf.window_sec)
    sample = ", ".join(str(x) for x in list(xf.sample_files or [])[:5])
    detail = "%s (pid %s) accessed %d distinct files rapidly -- possible data staging/exfiltration. Samples: %s" % (
        xf.comm, xf.pid, xf.distinct_files, sample or "-")
    if sensitive_hit:
        detail = "%s (pid %s) accessed %s sensitive files within %ss -- possible credential or data theft. Samples: %s" % (
            xf.comm, xf.pid, shown, xf.window_sec, sample or "-")
    critical = xf.severity == "critical"
    return {
        "ts": int(now * 1e9), "pid": int(xf.pid) if xf.pid is not None else -1, "ppid": -1, "uid": -1, "gid": -1,
        "source_ts": e.get("ts"),
        "machine_id": e.get("machine_id") or e.get("host") or "",
        "customer_id": e.get("customer_id") or "",
        "comm": "detection:" + EXFIL_RULE, "type": "detection", "score": 100 if critical else 80, "alert": True,
        "reasons": [EXFIL_RULE, title, "confidence:%d" % (90 if critical else 75), "severity:%s" % xf.severity,
                    "detection_method:deterministic_rule"],
        "file": detail, "daddr": None, "dport": None,
    }


def handle_exfil(e, det, publish, now=None):
    """One event in; returns the alert dict if a C20 alert was published."""
    if (e.get("type") or e.get("event_type") or "") not in EXFIL_TYPES:
        return None
    xf = det.check_event(e, now=now)
    if xf is None:
        return None
    a = build_exfil_alert(xf, e, now)
    publish(a)
    return a


def _imp():
    try:
        from lanes.topic_source import TopicSource
        from lanes.ghost_events import to_pipeline_event, event_to_legacy
    except ImportError:
        from topic_source import TopicSource
        from ghost_events import to_pipeline_event, event_to_legacy
    try:
        from detection.alert_publisher import AlertPublisher
    except ImportError:
        from alert_publisher import AlertPublisher
    return TopicSource, to_pipeline_event, AlertPublisher, event_to_legacy


def main():
    logging.basicConfig(level=os.environ.get("GHOST_LOG_LEVEL", "INFO"),
                        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    os.environ["GHOST_TOPIC_MAX_LAG"] = "0"      # this lane never sheds (forced, not setdefault)
    TopicSource, to_pipeline_event, AlertPublisher, event_to_legacy = _imp()
    source = TopicSource.from_env(group="ghost-ransom-v1", offset_reset="latest")
    pub = AlertPublisher.from_env()
    det = EventRansomwareDetector()
    xdet = ExfiltrationDetector()
    stop = {"v": False}
    for sg in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sg, lambda *_: stop.__setitem__("v", True))
    seen = hits = xhits = 0
    last = time.time()
    log.info("ransomware lane started")
    while not stop["v"]:
        liveness.beat()
        evs = source.fetch_events()
        if not evs:
            time.sleep(0.2)
        for ev in evs or []:
            try:
                d = to_pipeline_event(ev)
                if not d:
                    continue
                with_entropy(d, ev, event_to_legacy)
                if not d.get("customer_id"):
                    d["customer_id"] = getattr(ev, "tenant_id", "") or ""
                if not d.get("machine_id"):
                    d["machine_id"] = getattr(ev, "endpoint_id", "") or ""
                seen += 1
                if handle(d, det, pub.publish):
                    hits += 1
                if handle_exfil(d, xdet, pub.publish):
                    xhits += 1
            except Exception:
                log.exception("event handling failed")
        try:
            pub.service()
        except Exception:
            log.exception("alert publisher service failed")
        if time.time() - last >= 60:
            log.info("ransomware lane: events=%d alerts=%d exfil_alerts=%d", seen, hits, xhits)
            last = time.time()
    log.info("ransomware lane stopping")
    try:
        source.close()   # leave the consumer groups cleanly so a restart does not wait for the stale member
    except Exception:
        log.exception("closing consumers failed")


if __name__ == "__main__":
    main()
