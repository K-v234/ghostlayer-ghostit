"""Low-interaction SSH honeypot (Blueprint 07/13 deception). Accepts connections, records every login attempt, grants NOTHING:
no authentication ever succeeds and no channel (shell, exec, forwarding) is ever opened. Alerts go through the canary alert path
(durable topic + spool) as canary_hit events. Passwords are never stored: only their length and a short hash prefix."""
import hashlib
import hmac
import logging
import os
import socket
import sys
import threading
import time

import paramiko

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "canary"))
from alerts import AlertForwarder, CanaryAlert  # noqa: E402

log = logging.getLogger("ssh-honeypot")
BANNER = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
# Moving-target banner (opt-in). Real OpenSSH version strings of commonly deployed systems. Which one is shown changes every period
# (GHOST_HONEYPOT_BANNER_PERIOD_H hours, default 24), chosen by an HMAC of the period number under GHOST_MTD_SECRET, so an outsider cannot
# predict the next one and a restart shows the same banner as before (no state is kept). Off unless GHOST_HONEYPOT_BANNER_ROTATE=1 AND the secret is set.
BANNERS = (
    "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6",
    "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5",
    "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3",
    "SSH-2.0-OpenSSH_7.4",
    "SSH-2.0-OpenSSH_8.0",
)


def banner_for(now=None, env=None):
    env = os.environ if env is None else env
    if env.get("GHOST_HONEYPOT_BANNER_ROTATE") != "1":
        return BANNER
    try:
        secret = bytes.fromhex(env.get("GHOST_MTD_SECRET", ""))
        period = max(1, int(float(env.get("GHOST_HONEYPOT_BANNER_PERIOD_H", "24")) * 3600))
    except ValueError:
        return BANNER
    if len(secret) < 16:
        return BANNER                                  # no usable secret: never rotate on a guessable key
    bucket = int((time.time() if now is None else now) // period)
    return BANNERS[int.from_bytes(hmac.new(secret, b"ssh-banner:%d" % bucket, "sha256").digest()[:4], "big") % len(BANNERS)]
MAX_CONNS, LIFETIME_S = 32, 30
RATE_WINDOW_S, RATE_MAX = 60, 20


class _Honey(paramiko.ServerInterface):
    def __init__(self, report):
        self.report = report

    def get_allowed_auths(self, username):
        return "password,publickey"

    def check_auth_password(self, username, password):
        self.report("ssh_auth_password", username, {"password_length": len(password), "password_sha256_12": hashlib.sha256(password.encode("utf-8", "replace")).hexdigest()[:12]})
        return paramiko.AUTH_FAILED

    def check_auth_publickey(self, username, key):
        self.report("ssh_auth_publickey", username, {"key_type": key.get_name(), "fingerprint_md5": key.get_fingerprint().hex()})
        return paramiko.AUTH_FAILED

    def check_channel_request(self, kind, chanid):
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED


class SSHHoneypot:
    def __init__(self, port=2222, hostkey_path="/spool/ssh_host_rsa.key", forwarder=None, host="0.0.0.0"):
        self.forwarder = forwarder or AlertForwarder()
        self.hostkey = self._hostkey(hostkey_path)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port)); self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.slots = threading.BoundedSemaphore(MAX_CONNS)
        self._rate, self._lock, self.suppressed = {}, threading.Lock(), 0

    @staticmethod
    def _hostkey(path):
        try:
            return paramiko.RSAKey.from_private_key_file(path)
        except (OSError, paramiko.SSHException):
            k = paramiko.RSAKey.generate(2048)
            try:
                os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.close(fd)
                k.write_private_key_file(path)
            except OSError:
                pass
            return k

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

    def _report(self, ip, kind, user, extra):
        if not self._allowed(ip):
            return
        desc = "SSH honeypot %s user=%s" % (kind, (user or "")[:40])
        try:
            self.forwarder.send(CanaryAlert(token_id="honeypot-ssh", token_type="honeypot_ssh", description=desc, hit_by=ip, hit_method=kind, extra=dict(extra, port=self.port)))
        except Exception as e:                      # reporting must never take the honeypot down
            log.error("alert failed: %s", e)

    def _handle(self, conn, addr):
        ip = addr[0]
        try:
            self._report(ip, "ssh_connect", "", {})
            conn.settimeout(LIFETIME_S)
            t = paramiko.Transport(conn)
            t.local_version = banner_for()
            t.add_server_key(self.hostkey)
            t.start_server(server=_Honey(lambda kind, user, extra: self._report(ip, kind, user, extra)))
            t.join(LIFETIME_S)
            t.close()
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


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [ssh-honeypot] %(levelname)s %(message)s")
    hp = SSHHoneypot(port=int(os.environ.get("HONEYPOT_PORT", "2222")), hostkey_path=os.environ.get("HONEYPOT_HOSTKEY", "/spool/ssh_host_rsa.key"))
    try:                                           # optional passive decoys (SMB/RDP/MySQL/MSSQL); off unless GHOST_DECOY_PORTS is set
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import decoy_listener
        decoy_listener.start_from_env(hp.forwarder)
    except Exception as e:                         # a decoy problem must never stop the SSH honeypot
        log.error("decoys not started: %s", e)
    log.info("SSH honeypot listening on %d (nothing is ever granted)", hp.port)
    hp.serve_forever()
