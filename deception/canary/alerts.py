"""
Ghost IT — Canary Alert Forwarder
Publishes canary hit events to the replicated alerts topic.
Canary hits are ALWAYS score=100, alert=True — zero ambiguity.
"""
from __future__ import annotations
import json
import os
import socket
import logging
import time
from dataclasses import dataclass
from typing import Optional

log = logging.getLogger(__name__)


@dataclass
class CanaryAlert:
    token_id:    str
    token_type:  str
    description: str
    hit_by:      str        # IP or process that triggered it
    hit_method:  str        # http_request | file_open | credential_use
    extra:       dict


class AlertForwarder:
    """
    Publishes canary hits to the replicated alerts topic as score=100 events (durable: spooled on disk while the broker is down).
    The old TCP send to the pipeline was removed; with no tenant configured a hit is logged at CRITICAL, never dropped silently.
    """

    def __init__(self):
        self._pub = None

    def _make_event(self, alert: CanaryAlert) -> dict:
        return {
            "ts":          int(time.time_ns()),
            "pid":         0,
            "ppid":        0,
            "uid":         0,
            "gid":         0,
            "comm":        "canary",
            "type":        "canary_hit",
            "score":       100,
            "alert":       True,
            "reasons":     [
                f"canary_hit:{alert.token_type}",
                f"method:{alert.hit_method}",
                alert.description,
                "playbook:available",  # V1.5: canary_hit always has a
                                        # real playbook (see playbooks/
                                        # incident_playbooks.py) -- tag
                                        # it here directly since this
                                        # event never routes through
                                        # detection/engine.py's own
                                        # tagging logic.
            ],
            "file":        alert.description,
            "daddr":       alert.hit_by,
            "canary_id":   alert.token_id,
            "canary_extra": alert.extra,
        }

    def _publisher(self):
        if self._pub is None:
            import threading
            from alert_publisher import AlertPublisher      # the detection engine's durable alert publisher (mounted into the canary)
            pub = AlertPublisher.from_env()
            def _service():
                while True:
                    time.sleep(10); pub.service()            # retries the on-disk spool when the broker was down
            threading.Thread(target=_service, daemon=True).start()
            self._pub = pub
        return self._pub

    def _send_durable(self, event: dict) -> bool:
        """Durable alert path (replicated topic + on-disk spool). Needs the deployment's tenant (GHOST_DECEPTION_TENANT)."""
        tenant = os.environ.get("GHOST_DECEPTION_TENANT", "")
        if not tenant:
            return False
        try:
            e = dict(event)
            machine = e.get("machine_id") or os.environ.get("GHOST_DECEPTION_MACHINE") or socket.gethostname()
            e["customer_id"], e["machine_id"], e["source_ts"] = tenant, machine, e.get("ts")
            pub = self._publisher()
            pub.publish(e)
            pub.service()
            return True
        except Exception as ex:
            log.error(f"canary alert: durable path unavailable ({ex}); falling back to the pipeline socket")
            return False

    def send(self, alert: CanaryAlert):
        event = self._make_event(alert)
        if self._send_durable(event):
            log.warning(f"CANARY HIT [{alert.token_type}] {alert.description} | trigger={alert.hit_method} | by={alert.hit_by} (durable path)")
            return
        # No other path: the legacy TCP send to the pipeline was removed. Never lose a hit silently.
        log.critical("CANARY HIT NOT DELIVERED (no durable path: set GHOST_DECEPTION_TENANT and the broker settings) "
                     f"[{alert.token_type}] {alert.description} | by={alert.hit_by} | event={json.dumps(event)}")
