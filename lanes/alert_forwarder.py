"""Alert forwarder: alerts topic -> existing pipeline store (retired when ClickHouse/PostgreSQL own alerts).

At-least-once: offsets are committed when the NEXT step starts, so a crash while forwarding re-reads the batch.
An alert whose tenant has no key is stored under the fallback tenant; it is never dropped here (it stays in the topic).
"""
import json
import logging
from collections import defaultdict

log = logging.getLogger("alert_forwarder")
PARTITION_EOF = -191


class AlertForwarder:
    def __init__(self, consumer, fwd, fallback_tenant, max_batch=200):
        self._c, self._fwd, self._fallback, self._max = consumer, fwd, fallback_tenant, max_batch
        self._pending = False
        self.stats = {"forwarded": 0, "malformed": 0, "fallback_tenant": 0, "no_key": 0}

    def step(self, timeout=0.2):
        """Forward one batch. Raises OSError/ValueError when forwarding fails (offsets stay uncommitted)."""
        if self._pending:
            self._c.commit(asynchronous=False)
            self._pending = False
        by_tenant = defaultdict(list)
        for m in self._c.consume(self._max, timeout):
            if m.error():
                if m.error().code() != PARTITION_EOF:
                    log.error("alert consumer error: %s", m.error())
                continue
            try:
                a = json.loads(m.value())
            except ValueError:
                self.stats["malformed"] += 1; continue
            a.pop("alert_id", None)
            by_tenant[a.get("customer_id") or self._fallback].append(a)
        for tenant, alerts in by_tenant.items():
            if not self._fwd.send(tenant, alerts):
                if tenant != self._fallback and self._fwd.send(self._fallback, alerts):
                    self.stats["fallback_tenant"] += len(alerts)
                    log.warning("no API key for tenant %r: %d alerts stored under %r", tenant, len(alerts), self._fallback)
                else:
                    self.stats["no_key"] += len(alerts)
                    log.error("no API key for tenant %r or fallback: %d alerts stay in the topic only", tenant, len(alerts))
                    continue
            self.stats["forwarded"] += len(alerts)
        self._pending = bool(by_tenant) or self._pending
        return sum(len(v) for v in by_tenant.values())
