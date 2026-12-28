"""Passive decoy listeners for the ports lateral movement and scanners go for (SMB, RDP, MySQL, MSSQL). Low interaction by design:
the listener accepts a connection, reads at most 256 bytes once, records WHO touched it and what kind of probe it looks like, and closes.
It NEVER sends a byte back, never parses past a few header bytes, never stores the payload (only a 16-byte hex preview and, for RDP, a
sanitised username from the connection cookie), and grants nothing. Nobody has a reason to touch these ports on a decoy host, so any touch is a signal.
Reports use the same alert path as the SSH honeypot (token_type honeypot_<proto>, hit_method decoy_probe). Off unless GHOST_DECOY_PORTS is set."""
import logging
import os
import re
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "canary"))

log = logging.getLogger("decoy")
READ_BYTES = 256
READ_TIMEOUT_S = 3.0
MAX_CONNS = 64
RATE_MAX = 5            # reports per source address per window; the rest are counted, not sent
RATE_WINDOW_S = 60.0
KNOWN = ("smb", "rdp", "mysql", "mssql")
_COOKIE = re.compile(rb"mstshash=([\x21-\x7e]{1,40})")


def classify(proto, data):
    """Header-level hints only. Returns a small dict that is safe to put in an alert."""
    info = {"proto": proto, "bytes": len(data), "preview_hex": data[:16].hex()}
    if proto == "smb":
        magic = data[4:8]
        info["probe"] = "smb1" if magic == b"\xffSMB" else "smb2" if magic == b"\xfeSMB" else "netbios_session" if data[:1] == b"\x81" else "unknown"
    elif proto == "rdp":
        info["probe"] = "x224_connection_request" if data[:2] == b"\x03\x00" else "unknown"
        m = _COOKIE.search(data)
        if m:
            info["rdp_cookie_user"] = re.sub(r"[^A-Za-z0-9._\\$@-]", "?", m.group(1).decode("ascii", "replace"))[:32]
    elif proto == "mssql":
        info["probe"] = "tds_prelogin" if data[:1] == b"\x12" else "unknown"
    else:
        info["probe"] = "client_first_bytes" if data else "no_data"
    if not data:
        info["probe"] = "connect_only"
    return info


class DecoyListener:
    def __init__(self, proto, port, forwarder, host="0.0.0.0", read_timeout=READ_TIMEOUT_S):
        if proto not in KNOWN:
            raise ValueError("unknown decoy protocol %r" % proto)
        self.proto, self.forwarder, self.read_timeout = proto, forwarder, read_timeout
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port)); self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.slots = threading.BoundedSemaphore(MAX_CONNS)
        self._rate, self._lock, self.suppressed = {}, threading.Lock(), 0

    def _allowed(self, ip):
        now = time.time()
        with self._lock:
            start, n = self._rate.get(ip, (now, 0))
            if now - start > RATE_WINDOW_S:
                start, n = now, 0
            self._rate[ip] = (start, n + 1)
            if len(self._rate) > 5000:
                self._rate = {k: v for k, v in self._rate.items() if now - v[0] <= RATE_WINDOW_S}
            if n >= RATE_MAX:
                self.suppressed += 1
                return False
        return True

    def _report(self, ip, info):
        if not self._allowed(ip):
            return
        try:
            from alerts import CanaryAlert
            self.forwarder.send(CanaryAlert(token_id="decoy-" + self.proto, token_type="honeypot_" + self.proto,
                                            description="Decoy %s probe (%s)" % (self.proto.upper(), info.get("probe", "")),
                                            hit_by=ip, hit_method="decoy_probe", extra=info))
        except Exception as e:                       # reporting must never take the decoy down
            log.error("alert failed: %s", e)

    def _handle(self, conn, addr):
        try:
            conn.settimeout(self.read_timeout)
            try:
                data = conn.recv(READ_BYTES)
            except (socket.timeout, OSError):
                data = b""
            self._report(addr[0], classify(self.proto, data))
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass
            self.slots.release()

    def serve_forever(self):
        while True:
            try:
                conn, addr = self.sock.accept()
            except OSError:
                return
            if not self.slots.acquire(blocking=False):
                conn.close(); continue
            threading.Thread(target=self._handle, args=(conn, addr), daemon=True).start()

    def close(self):
        self.sock.close()


def parse_ports(spec):
    """'smb=4450,rdp=3390' -> {'smb': 4450, 'rdp': 3390}; bad entries are skipped, never raised."""
    out = {}
    for part in (spec or "").replace(";", ",").split(","):
        if "=" not in part:
            continue
        k, v = part.split("=", 1)
        k = k.strip().lower()
        try:
            n = int(v)
        except ValueError:
            continue
        if k in KNOWN and 1 <= n <= 65535:
            out[k] = n
    return out


def start_from_env(forwarder=None, env=None):
    """Starts one daemon thread per configured decoy. Returns the listeners (empty when GHOST_DECOY_PORTS is not set)."""
    env = os.environ if env is None else env
    ports = parse_ports(env.get("GHOST_DECOY_PORTS", ""))
    if not ports:
        return []
    if forwarder is None:
        from alerts import AlertForwarder
        forwarder = AlertForwarder()
    started = []
    for proto, port in ports.items():
        try:
            d = DecoyListener(proto, port, forwarder)
        except OSError as e:
            log.error("decoy %s cannot bind %s: %s", proto, port, e)
            continue
        threading.Thread(target=d.serve_forever, daemon=True).start()
        log.info("decoy %s listening on %d (nothing is ever sent or granted)", proto, d.port)
        started.append(d)
    return started
