"""Prometheus text endpoint of the detection engine (standard library only, internal network only).

Exposes the background counters (_BG in the engine module), the topic source stats (including how many
standard-lane events the lag limit skipped), the lag limit itself and the checkpoint stats. Reading these
is lock-free and cheap. Nothing here may ever stop or slow detection: a bind failure is logged and ignored.
"""
import logging
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

log = logging.getLogger("detection.metrics")

_BG_KEYS = (("obs_sent", "Observation batches sent"),
            ("obs_dropped", "Observations dropped"),
            ("batches_failed", "Batches that failed to send"),
            ("post_dropped", "Posts to the side stores dropped"),
            ("dna_dropped", "DNA updates dropped"))
_TOPIC_KEYS = (("events", "Events read from the topics"),
               ("duplicates", "Duplicate events skipped"),
               ("malformed", "Malformed events skipped"),
               ("shed", "Standard-lane events skipped by the lag limit (stored, not judged live)"))
_CK_KEYS = (("saved", "Detector checkpoint rows written"),
            ("errors", "Detector checkpoint failures"),
            ("skipped_unchanged", "Checkpoint components skipped because nothing changed"))


def _num(v):
    if isinstance(v, bool):
        return None
    try:
        f = float(v)
    except (TypeError, ValueError):
        return None
    if f != f or f in (float("inf"), float("-inf")):
        return None
    return int(f) if f == int(f) else f


def collect(engine):
    rows = []
    mod = sys.modules.get(type(engine).__module__)
    bg = getattr(mod, "_BG", None)
    bg = bg if isinstance(bg, dict) else {}
    for k, h in _BG_KEYS:
        rows.append(("ghostit_detection_%s_total" % k, h, "counter", _num(bg.get(k, 0)) or 0))
    src = getattr(engine, "_topic_src", None)
    st = getattr(src, "stats", None)
    st = st if isinstance(st, dict) else {}
    for k, h in _TOPIC_KEYS:
        rows.append(("ghostit_detection_topic_%s_total" % k, h, "counter", _num(st.get(k, 0)) or 0))
    ml = _num(getattr(src, "_max_lag", None))
    if ml is not None:
        rows.append(("ghostit_detection_topic_max_lag", "Standard-lane lag limit in events (0 = off)", "gauge", ml))
    ck = getattr(getattr(engine, "_ckpt", None), "stats", None)
    ck = ck if isinstance(ck, dict) else {}
    for k, h in _CK_KEYS:
        rows.append(("ghostit_detection_checkpoint_%s_total" % k, h, "counter", _num(ck.get(k, 0)) or 0))
    rows.append(("ghostit_detection_event_errors_total", "Events whose analysis raised and were quarantined and skipped", "counter", _num(getattr(engine, "event_errors", 0)) or 0))
    return rows


def render(engine):
    out = []
    for name, help_, typ, val in collect(engine):
        out.append("# HELP %s %s" % (name, help_))
        out.append("# TYPE %s %s" % (name, typ))
        out.append("%s %s" % (name, val))
    return "\n".join(out) + "\n"


class _Handler(BaseHTTPRequestHandler):
    engine = None

    def do_GET(self):
        if self.path.split("?", 1)[0] != "/metrics":
            self.send_response(404)
            self.end_headers()
            return
        try:
            body = render(self.engine).encode("utf-8")
        except Exception as e:
            log.warning("metrics render failed: %s", e)
            self.send_response(500)
            self.end_headers()
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def start(engine, host=None, port=None):
    host = host or os.environ.get("GHOST_METRICS_HOST", "0.0.0.0")
    port = int(os.environ.get("GHOST_METRICS_PORT", "9111")) if port is None else int(port)
    try:
        srv = ThreadingHTTPServer((host, port), type("H", (_Handler,), {"engine": engine}))
    except Exception as e:
        log.warning("metrics endpoint not started on %s:%s: %s", host, port, e)
        return None
    threading.Thread(target=srv.serve_forever, name="metrics", daemon=True).start()
    log.info("metrics endpoint on %s:%s", host, srv.server_address[1])
    return srv
