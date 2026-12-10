"""Decoy identity rotation for the canary's HTTP face: Server banner and hostname change on an unpredictable schedule.
The schedule comes from HMAC(deployment secret, asset id : rotation count); the secret is random per deployment (never derived from public
names) and persisted with the state so rotations survive restarts. Values are chosen with `secrets`."""
import hashlib
import hmac
import json
import os
import secrets
import threading
import time

SCHEDULE = {"service_banner": (24 * 3600, 48 * 3600), "hostname": (12 * 3600, 24 * 3600)}
BANNERS = ["Apache/2.4.58 (Ubuntu)", "Apache/2.4.52 (Debian)", "nginx/1.24.0", "nginx/1.22.1", "Microsoft-IIS/10.0", "lighttpd/1.4.71"]
HOST_PREFIXES = ["WORKSTATION", "DESKTOP", "PC", "CLIENT", "WS", "SRV", "FILESRV"]


class DecoyIdentity:
    def __init__(self, state_path=None, now=None, divisor=None):
        self.path = state_path or os.environ.get("GHOST_MTD_STATE", "/spool/mtd_state.json")
        self.div = float(divisor or os.environ.get("GHOST_MTD_SCHEDULE_DIV", "1"))
        self._lock = threading.Lock()
        self._callbacks = []
        self._mtime = None
        self._secret = self._load_secret()
        self._state = self._load(now if now is not None else time.time())

    # ---- persistence ----
    def _load_secret(self):
        sp = self.path + ".secret"
        try:
            with open(sp, "rb") as f:
                s = f.read()
            if len(s) >= 32:
                return s
        except OSError:
            pass
        s = secrets.token_bytes(32)
        try:
            os.makedirs(os.path.dirname(sp) or ".", exist_ok=True)
            fd = os.open(sp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(s)
        except OSError:
            pass                                   # in-memory only if the volume is not writable
        return s

    def _fresh(self, now):
        return {"service_banner": {"value": secrets.choice(BANNERS), "count": 0, "last": now},
                "hostname": {"value": "%s-%d" % (secrets.choice(HOST_PREFIXES), 100 + secrets.randbelow(900)), "count": 0, "last": now}}

    def _load(self, now):
        try:
            with open(self.path) as f:
                st = json.load(f)
            if all(k in st for k in SCHEDULE):
                self._mtime = self._sig()
                return st
        except (OSError, ValueError):
            pass
        st = self._fresh(now)
        self._save(st)
        return st

    def _save(self, st):
        try:
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(st, f)
            os.replace(tmp, self.path)
            self._mtime = self._sig()
        except OSError:
            pass

    def _sig(self):
        st = os.stat(self.path)
        return (st.st_mtime_ns, st.st_ino, st.st_size)

    def _refresh_from_disk(self):
        try:
            m = self._sig()
            if m != self._mtime:
                with open(self.path) as f:
                    st = json.load(f)
                if all(k in st for k in SCHEDULE):
                    self._state, self._mtime = st, m
        except (OSError, ValueError):
            pass

    # ---- schedule ----
    def due_after(self, asset):
        lo, hi = SCHEDULE[asset]
        lo, hi = lo / self.div, hi / self.div
        h = hmac.new(self._secret, ("%s:%d" % (asset, self._state[asset]["count"])).encode(), hashlib.sha256).digest()
        return lo + (int.from_bytes(h[:8], "big") % max(1, int(hi - lo)))

    def on_rotation(self, cb):
        self._callbacks.append(cb)

    def _new_value(self, asset, old):
        if asset == "service_banner":
            return secrets.choice([b for b in BANNERS if b != old])
        while True:
            v = "%s-%d" % (secrets.choice(HOST_PREFIXES), 100 + secrets.randbelow(900))
            if v != old:
                return v

    def rotate(self, asset, now=None):
        now = now if now is not None else time.time()
        with self._lock:
            a = self._state[asset]
            old, a["value"] = a["value"], self._new_value(asset, a["value"])
            a["count"] += 1
            a["last"] = now
            self._save(self._state)
            new = a["value"]
        for cb in self._callbacks:
            try:
                cb(asset, old, new)
            except Exception:
                pass
        return old, new

    def check(self, now=None):
        now = now if now is not None else time.time()
        with self._lock:
            self._refresh_from_disk()
            due = [k for k in SCHEDULE if now - self._state[k]["last"] >= self.due_after(k)]
        return [(k,) + self.rotate(k, now) for k in due]

    # ---- what the HTTP handler shows ----
    def banner(self):
        self._refresh_from_disk()
        return self._state["service_banner"]["value"]

    def hostname(self):
        self._refresh_from_disk()
        return self._state["hostname"]["value"]

    def start(self, every=60):
        def loop():
            while True:
                time.sleep(every)
                try:
                    self.check()
                except Exception:
                    pass
        threading.Thread(target=loop, daemon=True).start()
