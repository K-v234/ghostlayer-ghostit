"""
Ghost IT — C3: MTD WireGuard Announcements
All MTD rotation announcements go over WireGuard.
Never via plaintext DHCP/DNS — passive TAP cannot read.

Copyright (c) 2026 Ghost Layer Technologies. All rights reserved.
# STATUS: announcer sends signed UDP over the WireGuard tunnel and a verifier exists (tested offline);
# live proof over a real tunnel and wiring into the rotator are separate steps
"""
from __future__ import annotations
import os
import json
import time
import hmac
import hashlib
import logging
import socket
import subprocess
from collections import OrderedDict
from typing import List, Optional

log = logging.getLogger(__name__)

WG_INTERFACE = "wg-ghostit"
WG_CONFIG    = "/etc/wireguard/wg-ghostit.conf"
ANNOUNCE_PORT = int(os.environ.get("GHOST_MTD_ANNOUNCE_PORT", "9447"))
MAX_AGE_S = 30

# dataclass_lite removed

class MTDAnnouncement:
    def __init__(self, asset_id, asset_type, old_val, new_val, timestamp=None, nonce=None):
        self.asset_id   = asset_id
        self.asset_type = asset_type
        self.old_value  = old_val
        self.new_value  = new_val
        self.timestamp  = timestamp or time.time()
        self.nonce      = nonce or os.urandom(8).hex()

    def to_dict(self) -> dict:
        return {
            "asset_id":   self.asset_id,
            "asset_type": self.asset_type,
            "old_value":  self.old_value,
            "new_value":  self.new_value,
            "timestamp":  self.timestamp,
            "nonce":      self.nonce,
        }

    def sign(self, secret: bytes) -> str:
        """HMAC-sign announcement for authenticity."""
        body = json.dumps(self.to_dict(), sort_keys=True).encode()
        return hmac.new(secret, body, 'sha256').hexdigest()


def load_secret(path: Optional[str] = None) -> bytes:
    """The per-deployment announcement secret. There is no built-in default: a constant in the source would let
    anyone who can read the repository forge a rotation announcement."""
    path = path or os.environ.get("GHOST_MTD_SECRET_FILE", "")
    if not path:
        raise RuntimeError("GHOST_MTD_SECRET_FILE is not set: MTD announcements need a per-deployment secret")
    with open(path, "rb") as fh:
        data = fh.read().strip()
    if len(data) < 32:
        raise RuntimeError("MTD announce secret is too short (need at least 32 bytes)")
    return data


def parse_peer_addresses(text: str) -> List[str]:
    """`wg show <if> allowed-ips` -> the IPv4 tunnel addresses (/32) of the peers."""
    out = []
    for line in text.splitlines():
        for tok in line.replace("\t", " ").split()[1:]:
            if tok.endswith("/32") and tok.count(".") == 3:
                out.append(tok[:-3])
    return out


class AnnouncementVerifier:
    """Receiving side: authentic (HMAC), fresh (max_age either way) and not seen before (nonce cache)."""

    def __init__(self, secret: bytes, max_age: float = MAX_AGE_S, clock=time.time, cache: int = 4096):
        self._secret, self._max_age, self._clock, self._cache = secret, max_age, clock, cache
        self._seen: "OrderedDict[str, float]" = OrderedDict()

    def verify(self, raw) -> Optional[dict]:
        try:
            payload = json.loads(raw) if isinstance(raw, (bytes, bytearray, str)) else raw
            msg, sig = payload["msg"], payload["sig"]
            body = json.dumps(msg, sort_keys=True).encode()
            if not hmac.compare_digest(hmac.new(self._secret, body, "sha256").hexdigest(), str(sig)):
                return None
            now = self._clock()
            age = now - float(msg["timestamp"])
            nonce = str(msg["nonce"])
            if abs(age) > self._max_age or not nonce:
                return None
            for k in [k for k, t in self._seen.items() if now - t > 2 * self._max_age]:
                del self._seen[k]
            if nonce in self._seen:
                return None
            self._seen[nonce] = now
            while len(self._seen) > self._cache:
                self._seen.popitem(last=False)
            return msg
        except (KeyError, TypeError, ValueError):
            return None


class WireGuardAnnouncer:
    """
    Sends MTD rotation announcements to every WireGuard peer's tunnel address as a signed UDP datagram, so a passive
    tap on the underlying network sees only WireGuard packets. Without the interface it logs and sends nothing.
    """

    def __init__(self, secret: Optional[bytes] = None, interface: str = WG_INTERFACE, port: int = ANNOUNCE_PORT):
        self._secret = secret if secret is not None else load_secret()
        self._interface, self._port = interface, port
        self._wg_available = self._check_wireguard()
        if self._wg_available:
            log.info("WireGuard available: MTD announcements encrypted")
        else:
            log.warning("WireGuard not configured: MTD in local-only mode")

    def _check_wireguard(self) -> bool:
        try:
            return subprocess.run(["ip", "link", "show", self._interface], capture_output=True, timeout=2).returncode == 0
        except Exception:
            return False

    def peer_addresses(self) -> List[str]:
        try:
            r = subprocess.run(["wg", "show", self._interface, "allowed-ips"], capture_output=True, text=True, timeout=5)
            return parse_peer_addresses(r.stdout) if r.returncode == 0 else []
        except Exception as e:
            log.error("wg show failed: %s", e)
            return []

    def build(self, asset_id: str, asset_type: str, old_value: str, new_value: str) -> dict:
        msg = MTDAnnouncement(asset_id, asset_type, old_value, new_value)
        return {"msg": msg.to_dict(), "sig": msg.sign(self._secret), "version": "2.0"}

    def announce(self, asset_id: str, asset_type: str, old_value: str, new_value: str) -> int:
        """Returns the number of peers the datagram was handed to (0 in local-only mode)."""
        payload = self.build(asset_id, asset_type, old_value, new_value)
        if not self._wg_available:
            log.info("[MTD] ANNOUNCE (local only, not sent): %s %s -> %s", asset_type, old_value, new_value)
            return 0
        return self._send(payload)

    def _send(self, payload: dict) -> int:
        data = json.dumps(payload).encode()
        sent = 0
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for addr in self.peer_addresses():
                try:
                    sock.sendto(data, (addr, self._port))
                    sent += 1
                except OSError as e:
                    log.error("MTD announce to %s failed: %s", addr, e)
        return sent


def serve(bind_ip: str, port: int, secret: bytes, on_message, stop=None, timeout: float = 1.0) -> None:
    """Receiver loop: calls on_message(msg) for every verified announcement; everything else is dropped."""
    ver = AnnouncementVerifier(secret)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((bind_ip, port))
        sock.settimeout(timeout)
        while stop is None or not stop.is_set():
            try:
                data, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            msg = ver.verify(data)
            if msg is not None:
                on_message(msg)


class TopologyDecoyEmitter:
    """
    Emits fake ARP/mDNS/NetBIOS entries.
    Passive mapper builds topology that is 50% fabricated.
    """

    def __init__(self, subnet: str = "10.0.0"):
        self.subnet = subnet

    def emit_decoys(self, real_count: int):
        """Broadcast fake entries = real_count fake hosts."""
        import random
        for _ in range(real_count):
            fake_ip  = f"{self.subnet}.{random.randint(10, 254)}"
            fake_mac = ":".join(f"{random.randint(0,255):02x}" for _ in range(6))
            fake_host = f"WORKSTATION-{random.randint(100,999)}"

            # Send gratuitous ARP (requires root + arping)
            self._send_garp(fake_ip, fake_mac)
            log.debug(f"[MTD] Decoy: {fake_host} @ {fake_ip} ({fake_mac})")

    def _send_garp(self, ip: str, mac: str):
        """Send gratuitous ARP for a fake IP."""
        try:
            subprocess.run(
                ["arping", "-c", "1", "-S", ip, "-s", mac, "-I", "eth0", ip],
                capture_output=True, timeout=2
            )
        except Exception:
            pass  # arping may not be available in dev

# Singletons
_announcer = None


def get_announcer() -> "WireGuardAnnouncer":
    """Built on first use (needs GHOST_MTD_SECRET_FILE), so importing this module needs no secret."""
    global _announcer
    if _announcer is None:
        _announcer = WireGuardAnnouncer()
    return _announcer


def attach(rotator, announcer: Optional["WireGuardAnnouncer"] = None) -> "WireGuardAnnouncer":
    """Announce every rotation of an MTDRotator: rotator.on_rotation(announcer.announce)."""
    announcer = announcer or get_announcer()
    rotator.on_rotation(announcer.announce)
    return announcer


topology_decoys     = TopologyDecoyEmitter()
