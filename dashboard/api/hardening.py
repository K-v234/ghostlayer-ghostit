"""Small, dependency-free helpers for the dashboard API (UI-03 login limit, UI-04 keyset cursor, UI-06 CORS default)."""
import threading
import time


def cors_origins(raw):
    """UI-06: the browser origins allowed to call this API. Unset or empty means NONE (same origin only: the dashboard is served by the
    same host). "*" is accepted only when it is written down on purpose. Returns (origins, warning or None)."""
    items = [o.strip() for o in (raw or "").split(",") if o.strip()]
    if not items:
        return [], None
    if "*" in items:
        return ["*"], "GHOST_CORS_ORIGINS=* lets any website call this API from a browser; list the dashboard origin instead"
    return items, None


class LoginLimiter:
    """UI-03: at most `max_fail` failed logins per client address in `window` seconds, then answers 429 until the oldest failure ages out.
    Complements the per-account lockout in identity.authenticate, which a spray across many usernames from one address never reaches."""

    def __init__(self, max_fail=10, window=300.0, max_keys=10000, clock=time.monotonic):
        self.max_fail, self.window, self.max_keys, self.clock = max_fail, window, max_keys, clock
        self._fails = {}
        self._lock = threading.Lock()

    def _prune(self, key, now):
        q = [t for t in self._fails.get(key, ()) if now - t < self.window]
        if q:
            self._fails[key] = q
        else:
            self._fails.pop(key, None)
        return q

    def retry_after(self, key):
        """Seconds to wait before the next attempt is accepted, or 0."""
        now = self.clock()
        with self._lock:
            q = self._prune(key, now)
            if len(q) < self.max_fail:
                return 0
            return max(1, int(self.window - (now - q[0])) + 1)

    def failure(self, key):
        now = self.clock()
        with self._lock:
            if key not in self._fails and len(self._fails) >= self.max_keys:
                for k in list(self._fails)[: self.max_keys // 10 + 1]:      # bounded memory: drop the oldest keys
                    self._fails.pop(k, None)
            self._prune(key, now)
            self._fails.setdefault(key, []).append(now)

    def success(self, key):
        with self._lock:
            self._fails.pop(key, None)


def encode_cursor(received_at, row_id):
    return "%d.%d" % (int(received_at), int(row_id))


def decode_cursor(text):
    """UI-04: `<received_at>.<id>` of the last row of the previous page. Raises ValueError on anything else (never reaches SQL)."""
    a, sep, b = (text or "").partition(".")
    if not sep or not a.isdigit() or not b.isdigit() or len(a) > 12 or len(b) > 20:
        raise ValueError("bad cursor")
    return int(a), int(b)


def cursor_condition(cursor):
    """SQL fragment (starts with ' AND ') for rows strictly older than the cursor, in the order (received_at DESC, id DESC)."""
    if not cursor:
        return ""
    at, rid = decode_cursor(cursor)
    return " AND (received_at < %d OR (received_at = %d AND id < %d))" % (at, at, rid)
