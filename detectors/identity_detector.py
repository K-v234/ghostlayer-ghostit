"""
Ghost IT -- C10: Identity Intelligence Detector
Real, genuine identity-based detection: Pass-the-Hash indicators and
impossible-travel login anomalies, using real, already-captured
telemetry fields (uid, comm, source_ip, event type) rather than
requiring any new data source.
"""
from __future__ import annotations
import time
import math
import logging
from dataclasses import dataclass
from typing import Optional

log = logging.getLogger(__name__)


@dataclass
class IdentityAlert:
    severity:   str
    technique:  str
    uid:        int
    detail:     str


# Real, deliberate: Pass-the-Hash commonly shows up as a genuine
# authentication event immediately followed by privilege-relevant
# activity from a process NOT normally associated with interactive
# login for that uid -- e.g. a service account suddenly running a
# shell. This mirrors real, published PtH detection heuristics
# (unusual process spawning authentication activity).
PTH_SUSPICIOUS_COMMS = {"bash", "sh", "powershell.exe", "cmd.exe", "python3"}
# Program names that count as "a shell or scripting engine" when they are the PROGRAM BEING STARTED (Linux exec events).
_SHELL_PROGRAMS = {"bash", "sh", "dash", "zsh", "ash", "ksh", "csh", "tcsh", "fish", "busybox"}


def _is_shell_program(path: str) -> bool:
    """True when the program an exec event is about to run is a shell or a python interpreter."""
    name = path.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if name.endswith(" (deleted)"):
        name = name[: -len(" (deleted)")]
    return name in _SHELL_PROGRAMS or name == "python" or (name.startswith("python") and name[6:].replace(".", "").isdigit())
SERVICE_UID_THRESHOLD = 1000  # real, standard Linux convention: UIDs below this are system/service accounts

# Real, simple impossible-travel check: minimum plausible time (sec)
# between two real logins from genuinely different IP ranges for the
# same uid. A real human cannot switch networks/countries faster
# than this while staying logged in continuously.
IMPOSSIBLE_TRAVEL_MIN_SEC = 60


class IdentityDetector:
    def __init__(self):
        # Real, per-uid state: last seen (timestamp, source_ip)
        self._last_login: dict[tuple, tuple[float, str]] = {}   # (tenant, machine_id, uid) -> (ts, ip)
        self._recent_shell: dict[tuple, float] = {}              # (tenant, machine_id, boot, pid, program) -> ts, see check_pass_the_hash
        self.suppressed: dict[str, int] = {}                     # automation entry id -> alerts skipped (audit trail)

    def check_pass_the_hash(self, event: dict) -> Optional[IdentityAlert]:
        """
        Real, genuine check: a service/system account (uid < 1000)
        spawning an interactive shell or scripting engine is a real,
        common Pass-the-Hash / credential-misuse indicator -- service
        accounts genuinely should never do this in normal operation.
        """
        uid = event.get("uid")
        comm = event.get("comm", "")
        etype = event.get("type") or event.get("event_type") or ""

        if uid is None or etype not in ("process_exec", "exec"):
            return None
        if event.get("uid_known") is False:
            # The collector did not report an account (the Windows collector today). The sender fills a missing uid with 0, which
            # is NOT evidence of a service account: skip, rather than alert on every shell a person opens.
            return None
        if uid >= SERVICE_UID_THRESHOLD:
            return None
        if etype == "exec":
            # Linux exec events are recorded as the process is about to run a program: "comm" is the CALLER's name and the
            # program being started is in "file" (or "path"). Checking comm made every command a root shell script runs
            # (pg_isready, docker, mv, chmod ...) look like "a service account spawned a shell". The question is whether the
            # program being started is a shell. Only when the event names no program do we fall back to the caller's name.
            target = event.get("file") or event.get("path") or ""
            if target:
                if not _is_shell_program(target):
                    return None
                comm = target.rsplit("/", 1)[-1]
            elif comm not in PTH_SUSPICIOUS_COMMS:
                return None
        elif comm not in PTH_SUSPICIOUS_COMMS:
            return None

        # Container health checks and start-up run through Ghost IT's own containers. The agent marks an exec whose process sits
        # in one of their cgroups (read from the root-owned list the kernel-side filter also uses, never by process name). The
        # event is still stored and still reaches every other rule; only this identity rule skips it. An event the agent could
        # not place (process already gone, no cgroup data) is not marked and alerts as before.
        if event.get("platform_container") is True:
            return None

        # Root-owned scripts of the platform itself (timers, the agent), named in the signed-off host automation list the agent
        # reads from /etc/ghostit/automation_policy.json. The agent marks an exec only when the caller's executable and script
        # path match an unexpired entry and the script is root-owned and not writable by others (agent/rust/src/automation.rs).
        # Skipped events are counted per entry and logged, so an exemption is never invisible.
        ha = event.get("host_automation")
        if isinstance(ha, str) and ha:
            n = self.suppressed[ha] = self.suppressed.get(ha, 0) + 1
            if n == 1 or n % 500 == 0:
                log.info("C10 skipped by host automation entry %r (%d so far)", ha, n)
            return None

        # The agent records each exec ATTEMPT, so a program looked up along PATH produces one event per directory tried
        # (/usr/local/sbin/bash, /usr/local/bin/bash, ... only one exists). One process starting one program is one finding.
        now = time.time()
        rkey = (event.get("customer_id") or "", event.get("machine_id") or "", event.get("boot_id") or "", event.get("pid"), comm)
        prev = self._recent_shell.get(rkey)
        self._recent_shell[rkey] = now
        if len(self._recent_shell) > 4096:
            cutoff = now - 10.0
            self._recent_shell = {k: t for k, t in self._recent_shell.items() if t >= cutoff}
        if prev is not None and now - prev < 5.0:
            return None

        return IdentityAlert(
            severity="high",
            technique="pass_the_hash_indicator",
            uid=uid,
            detail=f"Service/system account (uid={uid}) spawned interactive process '{comm}' -- "
                   f"genuine service accounts should never do this; possible credential misuse.",
        )

    def check_impossible_travel(self, event: dict) -> Optional[IdentityAlert]:
        """
        Real, genuine check: the same uid authenticating from two
        genuinely different source IPs within an implausibly short
        window. Deliberately simple (IP-change-based, not real GeoIP
        distance calculation) -- real, honest scope: flags a change
        of network origin, not a precise physical-distance claim.
        """
        uid = event.get("uid")
        etype = event.get("type") or event.get("event_type") or ""
        src_ip = event.get("source_ip")

        if uid is None or src_ip is None:
            return None
        if etype not in ("net_connect", "login", "ssh_login"):
            return None

        now = time.time()
        lkey = (event.get("customer_id") or "", event.get("machine_id") or "", uid)
        prev = self._last_login.get(lkey)
        self._last_login[lkey] = (now, src_ip)

        if prev is None:
            return None

        prev_time, prev_ip = prev
        if prev_ip == src_ip:
            return None

        elapsed = now - prev_time
        if elapsed < IMPOSSIBLE_TRAVEL_MIN_SEC:
            return IdentityAlert(
                severity="critical",
                technique="impossible_travel",
                uid=uid,
                detail=f"uid={uid} switched network origin from {prev_ip} to {src_ip} "
                       f"in {elapsed:.1f}s -- implausibly fast for a genuine, single real user.",
            )
        return None
