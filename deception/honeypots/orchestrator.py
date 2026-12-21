"""
Ghost IT — C3: Honeypot Orchestrator
Manages micro-honeypots with automatic runtime selection:
  - KVM available → Firecracker microVM (production, real kernel, hardware timing)
  - KVM unavailable → gVisor container (development fallback)

Copyright (c) 2026 Ghost Layer Technologies. All rights reserved.
# STATUS: gVisor fallback implemented; Firecracker path is a non-functional stub
"""
from __future__ import annotations
import os
import json
import logging
import subprocess
import threading
from dataclasses import dataclass, field
from typing import Optional
from pathlib import Path

log = logging.getLogger(__name__)

CONFIGS_DIR = Path(__file__).parent / "configs"
HONEYPOT_TYPES = ["smb", "ssh", "http", "rdp", "db"]

# ------------------------------------------------------------------ #
# KVM Detection                                                        #
# ------------------------------------------------------------------ #

def detect_runtime() -> str:
    """
    Detect available virtualisation runtime.
    Returns: 'firecracker' if KVM available, 'gvisor' as fallback.
    """
    try:
        # Pure-Python equivalent of `egrep -c '(vmx|svm)' /proc/cpuinfo` (no shell)
        import re
        with open("/proc/cpuinfo") as f:
            kvm_ok = any(re.search(r"(vmx|svm)", line) for line in f)
    except OSError:
        kvm_ok = False

    # Also check /dev/kvm exists
    if kvm_ok:
        kvm_ok = os.path.exists("/dev/kvm")

    mode = "firecracker" if kvm_ok else "gvisor"
    log.info(f"Honeypot runtime: {mode.upper()} ({'KVM available' if kvm_ok else 'KVM not available — using gVisor fallback'})")
    return mode

RUNTIME = detect_runtime()


def _endpoint_ip() -> str:
    """IP registered for the C14 suppressor. Defaults to 127.0.0.1 (dev);
    set GHOST_HONEYPOT_ENDPOINT_IP to the host/honeypot address in production."""
    return os.environ.get("GHOST_HONEYPOT_ENDPOINT_IP", "127.0.0.1")

# ------------------------------------------------------------------ #
# Honeypot Config                                                       #
# ------------------------------------------------------------------ #

@dataclass
class HoneypotConfig:
    name: str
    htype: str        # smb, ssh, http, rdp, db
    port: int
    image: str        # container/VM image
    network_ns: str   # network namespace name
    tap_device: str   # tap interface name
    running: bool = False
    pid: Optional[int] = None

# ------------------------------------------------------------------ #
# Orchestrator                                                          #
# ------------------------------------------------------------------ #

class HoneypotOrchestrator:
    """
    Manages all honeypot instances.
    Automatically uses Firecracker (KVM) or gVisor based on platform.
    """

    def __init__(self):
        self.runtime = RUNTIME
        self.honeypots: dict[str, HoneypotConfig] = {}
        self._lock = threading.Lock()
        log.info(f"HoneypotOrchestrator initialized — runtime={self.runtime}")

    def deploy(self, htype: str) -> bool:
        """Deploy a honeypot of the given type."""
        config_path = CONFIGS_DIR / f"{htype}.json"
        if not config_path.exists():
            log.warning(f"No config for honeypot type: {htype}")
            return False

        with open(config_path) as f:
            cfg = json.load(f)

        hp = HoneypotConfig(
            name=f"honeypot-{htype}",
            htype=htype,
            port=cfg["port"],
            image=cfg["image"],
            network_ns=f"ghosthoney-{htype}",
            tap_device=f"tap-honey-{htype}",
        )

        if self.runtime == "firecracker":
            success = self._deploy_firecracker(hp, cfg)
        else:
            success = self._deploy_gvisor(hp, cfg)

        if success:
            with self._lock:
                self.honeypots[htype] = hp
            log.info(f"Honeypot deployed: {htype} on port {hp.port} [{self.runtime}]")
            self._register_with_suppressor(hp)
        return success

    def _register_with_suppressor(self, hp: "HoneypotConfig"):
        """
        Register this honeypot's endpoint so C14 (alert-engine/correlator.py,
        running as a SEPARATE process inside ghostit-detection) knows not to
        double-alert on its own traffic. A direct Python import doesn't work
        here since deploy() and the detection engine run in different
        processes with separate memory -- confirmed: detection/engine.py
        never imports this orchestrator, so an in-process set update would
        silently update a copy the real detection engine never sees.
        Using a shared JSON file instead, polled periodically by correlator.py.
        gVisor path publishes on the HOST's IP, so the host address + the
        honeypot's port is the endpoint. Defaults to 127.0.0.1 (dev); override
        with GHOST_HONEYPOT_ENDPOINT_IP.
        NOTE: revisit once Firecracker's network-interface attachment is
        actually implemented -- production honeypots may get a real,
        separate IP instead of sharing the host's.
        """
        import json, os, time
        endpoints_file = os.path.expanduser("~/ghostlayer/data/honeypot_endpoints.json")
        os.makedirs(os.path.dirname(endpoints_file), exist_ok=True)
        endpoints = []
        if os.path.exists(endpoints_file):
            try:
                with open(endpoints_file) as f:
                    endpoints = json.load(f)
            except Exception:
                endpoints = []
        entry = {"ip": _endpoint_ip(), "port": hp.port, "htype": hp.htype, "registered_at": time.time()}
        endpoints = [e for e in endpoints if e.get("htype") != hp.htype]
        endpoints.append(entry)
        tmp_path = endpoints_file + ".tmp"
        with open(tmp_path, "w") as f:
            json.dump(endpoints, f, indent=2)
        os.replace(tmp_path, endpoints_file)
        log.info(f"Registered honeypot endpoint for C14 suppressor: {entry['ip']}:{hp.port} ({hp.htype})")

    def _deploy_gvisor(self, hp: HoneypotConfig, cfg: dict) -> bool:
        """Deploy honeypot using gVisor (runsc) — development fallback."""
        try:
            # Run container with gVisor runtime
            env_args = []
            for name in cfg.get("env", []):
                # Value is taken from the orchestrator's environment (never stored in the repo)
                if not os.environ.get(name):
                    log.error(f"gVisor deploy failed: required env var {name} is not set")
                    return False
                env_args += ["-e", name]
            cmd = [
                "docker", "run", "-d",
                "--runtime=runsc",              # gVisor runtime
                "--name", hp.name,
                "--network", "none",            # isolated network
                "-p", f"{hp.port}:{hp.port}",
                "--restart", "unless-stopped",
            ] + env_args + [
                cfg["image"]
            ] + cfg.get("args", [])

            result = subprocess.run(cmd, capture_output=True, text=True)
            if result.returncode != 0:
                log.error(f"gVisor deploy failed: {result.stderr}")
                return False

            hp.running = True
            log.info(f"gVisor honeypot running: {hp.name}")
            return True

        except Exception as e:
            log.error(f"gVisor deploy error: {e}")
            return False

    def _deploy_firecracker(self, hp: HoneypotConfig, cfg: dict) -> bool:
        """Deploy honeypot using Firecracker microVM — production mode.

        NOT FUNCTIONAL YET: urllib cannot talk to the Firecracker API socket
        (no http+unix support), and only boot-source is configured (no rootfs,
        network interface or InstanceStart). Deploys fail and are cleaned up.
        """
        try:
            socket_path = f"/tmp/firecracker-{hp.htype}.socket"

            # Start Firecracker process
            proc = subprocess.Popen(
                ["firecracker", "--api-sock", socket_path],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
            )
            hp.pid = proc.pid

            import time, urllib.request
            time.sleep(0.5)  # Wait for socket

            # Configure boot source
            boot_config = json.dumps({
                "kernel_image_path": cfg.get("kernel", "/opt/ghost/kernels/vmlinux-5.15"),
                "boot_args": "console=ttyS0 reboot=k panic=1 pci=off"
            }).encode()

            req = urllib.request.Request(
                f"http+unix://{socket_path}/boot-source",
                data=boot_config,
                method="PUT",
                headers={"Content-Type": "application/json"}
            )
            urllib.request.urlopen(req, timeout=5)

            hp.running = True
            log.info(f"Firecracker honeypot running: {hp.name}")
            return True

        except Exception as e:
            log.error(f"Firecracker deploy error: {e}")
            # Do not leave an orphaned, half-configured firecracker process behind
            try:
                if hp.pid:
                    os.kill(hp.pid, 15)
                    hp.pid = None
            except OSError:
                pass
            return False

    def stop(self, htype: str):
        """Stop a running honeypot."""
        with self._lock:
            hp = self.honeypots.get(htype)
        if not hp:
            return

        if self.runtime == "gvisor":
            subprocess.run(["docker", "stop", hp.name], capture_output=True)
            subprocess.run(["docker", "rm", hp.name], capture_output=True)
        elif hp.pid:
            subprocess.run(["kill", str(hp.pid)], capture_output=True)

        hp.running = False
        log.info(f"Honeypot stopped: {htype}")

    def get_status(self) -> dict:
        """Return status of all honeypots."""
        with self._lock:
            return {
                "runtime": self.runtime,
                "honeypots": {
                    htype: {
                        "running": hp.running,
                        "port": hp.port,
                        "type": hp.htype,
                    }
                    for htype, hp in self.honeypots.items()
                }
            }

    def get_honeypot_ips(self) -> set:
        """Return set of all active honeypot IPs — used by C14 suppressor."""
        ips = set()
        with self._lock:
            for hp in self.honeypots.values():
                if hp.running:
                    ips.add(_endpoint_ip())
        return ips

    def deploy_all(self):
        """Deploy all configured honeypot types."""
        for htype in HONEYPOT_TYPES:
            config_path = CONFIGS_DIR / f"{htype}.json"
            if config_path.exists():
                self.deploy(htype)

# Singleton
orchestrator = HoneypotOrchestrator()

def get_honeypot_ips() -> set:
    """Used by C14 to suppress duplicate alerts."""
    return orchestrator.get_honeypot_ips()
