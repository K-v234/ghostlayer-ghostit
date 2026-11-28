"""Read-only ClickHouse freshness probe: when did the control plane last receive an event from this endpoint?
Uses the HTTP interface with server-side parameters (no string-built SQL)."""
import os
import urllib.parse
import urllib.request


class TelemetryError(Exception):
    pass


class ClickHouseTelemetry:
    def __init__(self, url=None, user=None, password=None, database=None, timeout=8):
        self.url = url or "http://%s:8123/" % os.environ.get("GHOST_CH_HOST", "clickhouse")
        self.user = user or os.environ.get("GHOST_CH_USER", "ghostit")
        self.password = password if password is not None else os.environ.get("GHOST_CH_PASSWORD", "")
        self.database = database or os.environ.get("GHOST_CH_DATABASE", "ghostit")
        self.timeout = timeout

    def _scalar(self, sql, **params):
        q = urllib.parse.urlencode({"param_" + k: v for k, v in params.items()})
        req = urllib.request.Request(self.url + "?" + q, data=sql.encode(), method="POST", headers={
            "X-ClickHouse-User": self.user, "X-ClickHouse-Key": self.password, "X-ClickHouse-Database": self.database})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.read().decode().strip()
        except Exception as e:
            raise TelemetryError(str(e))

    def canary_hits(self, tenant, since_s):
        """Number of canary/honeypot hits for this tenant in the last since_s seconds."""
        since_s = max(1, int(since_s))
        out = self._scalar("SELECT count() FROM ghost_events WHERE customer_id = {t:String} AND type = 'canary_hit' "
                           "AND received_dt >= now() - toIntervalSecond({s:UInt32}) FORMAT TabSeparated", t=tenant, s=since_s)
        try:
            return int(out or 0)
        except ValueError:
            raise TelemetryError("unexpected answer %r" % out[:80])

    def last_received(self, tenant, endpoint):
        """Unix seconds of the newest event of this endpoint (0 if it never sent any)."""
        out = self._scalar("SELECT max(received_at) FROM ghost_events WHERE customer_id = {t:String} AND machine_id = {e:String} "
                           "FORMAT TabSeparated", t=tenant, e=endpoint)
        try:
            return int(out or 0)
        except ValueError:
            raise TelemetryError("unexpected answer %r" % out[:80])
