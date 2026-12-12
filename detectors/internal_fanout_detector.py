"""C21 internal fan-out: one process opening connections to many distinct private hosts on remote-admin ports.

Deterministic and stateful (per machine+pid sliding window). It reports fan-out, it does not prove lateral movement.
"""
import ipaddress
import os
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import List, Optional


def _env_int(name, default):
    try:
        return int(os.environ.get(name, default))
    except (TypeError, ValueError):
        return default


WINDOW_SEC = _env_int("GHOST_FANOUT_WINDOW_SEC", 3600)
MIN_PEERS = _env_int("GHOST_FANOUT_MIN_PEERS", 3)
MAX_KEYS = 2048
MAX_PEERS_PER_KEY = 64
SWEEP_EVERY = 256
ADMIN_PORTS = frozenset({22, 23, 135, 139, 445, 3389, 5985, 5986, 5900, 5901})
INFRA_COMMS = frozenset({"dockerd", "containerd", "containerd-shim", "runc", "docker-proxy", "systemd", "kubelet",
                        "ghost-agent", "ghostit-agent"})
ADMIN_CLIENTS = frozenset({"ssh", "scp", "sftp", "rsync", "ansible", "ansible-playbook", "sshpass", "pssh",
                           "mosh", "mosh-client"})


def _private_peer(addr):
    try:
        ip = ipaddress.ip_address(str(addr))
    except ValueError:
        return None
    if ip.version != 4:
        return None
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return None
    return str(ip) if ip.is_private else None


@dataclass
class FanoutAlert:
    severity: str
    comm: str
    pid: int
    peers: int
    window_sec: int
    ports: List[int]
    sample: List[str]


class InternalFanoutDetector:
    def __init__(self, window_sec: Optional[int] = None, min_peers: Optional[int] = None):
        self.window_sec = int(window_sec or WINDOW_SEC)
        self.min_peers = int(min_peers or MIN_PEERS)
        self._state = OrderedDict()
        self._n = 0

    def check_event(self, event: dict, now: Optional[float] = None) -> Optional[FanoutAlert]:
        if event.get("type") != "connect":
            return None
        comm = event.get("comm") or ""
        if comm in INFRA_COMMS:
            return None
        try:
            dport = int(event.get("dport") or 0)
        except (TypeError, ValueError):
            return None
        if dport not in ADMIN_PORTS:
            return None
        peer = _private_peer(event.get("daddr"))
        if peer is None:
            return None
        now = time.time() if now is None else float(now)
        cutoff = now - self.window_sec
        key = (event.get("machine_id") or event.get("host") or "", event.get("pid") or 0)

        st = self._state.get(key)
        if st is None:
            st = {"peers": {}, "ports": set(), "alerted": None, "last": now}
            self._state[key] = st
        else:
            self._state.move_to_end(key)
        peers = st["peers"]
        for ip in [ip for ip, t in peers.items() if t < cutoff]:
            del peers[ip]
        if not peers:
            st["ports"].clear()
        if peer in peers or len(peers) < MAX_PEERS_PER_KEY:
            peers[peer] = now
        st["ports"].add(dport)
        st["last"] = now
        while len(self._state) > MAX_KEYS:
            self._state.popitem(last=False)

        self._n += 1
        if self._n % SWEEP_EVERY == 0:
            for k in [k for k, v in self._state.items() if v["last"] < cutoff]:
                del self._state[k]

        if len(peers) >= self.min_peers and (st["alerted"] is None or now - st["alerted"] >= self.window_sec):
            st["alerted"] = now
            return FanoutAlert(
                severity="medium" if comm in ADMIN_CLIENTS else "high",
                comm=comm, pid=int(event.get("pid") or 0), peers=len(peers), window_sec=self.window_sec,
                ports=sorted(st["ports"]), sample=sorted(peers)[:5],
            )
        return None
