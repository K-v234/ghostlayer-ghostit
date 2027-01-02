"""Normalised event-type definitions for every native name the sender does not map yet (Ghost Event Contract v1, draft).

`registry.NATIVE_EVENTS` says which native names exist and which ones the sender already maps (`canonical_type` attribute, frozen
agent/sender/src/mapper.rs). This table defines the REST: for each one a canonical type, a family and written semantics, so every native
event a supported agent emits has a documented mapping. It is documentation and a test target only:

- the sender emits these canonical names in the additive `canonical_type` attribute (agent/sender/src/mapper.rs, equal to this table by
  test; the wire `event_type` is unchanged); `registry.canonical_for` still returns the native name unchanged for them;
- no adapter, storage path or detector reads this table, and no live consumer reads the attribute; no detector input changes;
- Linux and Windows are joined under one canonical name only where the meaning is comparable. Where it is not, the canonical name is the
  native name and `cross_platform` is False ("platform-specific": defined, with no artificial counterpart on the other platform).

Evidence labels: CODE-DERIVED (read from the agent source named), SOURCE-MEANING (the operating system's own meaning of the named call; the
agent's hook detail was not re-read, so what exactly the hook captures is UNVERIFIED unless a note says otherwise). Nothing here is a
detection claim."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Tuple

FAMILIES = ("process", "credential", "memory", "file", "network", "signal", "module", "persistence", "deception", "self_check", "auth",
            "control")


@dataclass(frozen=True)
class TypeDef:
    native_type: str
    canonical_type: str
    family: str
    cross_platform: bool        # True: a native name on the other platform shares this canonical type, with comparable meaning
    semantics: str
    evidence: str
    caution: str = ""           # what a reader must not assume (double counting, attempt vs success, fixed values, volume)


def _d(native, canonical, family, cross, semantics, evidence, caution=""):
    return TypeDef(native, canonical, family, cross, semantics, evidence, caution)


_SM = "SOURCE-MEANING"
_EV = "CODE-DERIVED agent/rust/src/events.rs"

TYPE_DEFS = (
    # ---- process
    _d("fork", "process_fork", "process", False, "A process made a copy of itself (fork).", _SM,
       "Creates a process but no new program image; the matching image event is exec."),
    _d("vfork", "process_fork", "process", False, "A process created a child that shares its memory until exec (vfork).", _SM,
       "Same canonical type as fork: the native name keeps the difference."),
    _d("clone", "process_fork", "process", False, "A process or thread was created with clone; the clone flags say which.", _SM,
       "Can be a THREAD, not a process; do not count clone as process creation without the flags."),
    _d("prctl", "process_control", "process", False, "A process changed its own attributes (name, no-new-privs, seccomp, dumpable and similar).", _SM,
       "The kind of change is in the native fields, not in this type; high volume from ordinary programs."),
    _d("ptrace", "process_trace", "process", False, "One process attached to or controlled another through ptrace.", _SM,
       "Debuggers and tracers use it as well as attackers. Not comparable to Windows thread injection."),
    # ---- credential and privilege
    _d("setuid", "credential_change", "credential", False, "A process asked to set its user id.", _SM,
       "The hook sees the request; whether the kernel applied it is UNVERIFIED."),
    _d("setgid", "credential_change", "credential", False, "A process asked to set its group id.", _SM,
       "Request, not confirmed result (UNVERIFIED)."),
    _d("setreuid", "credential_change", "credential", False, "A process asked to set its real and effective user ids.", _SM,
       "Request, not confirmed result (UNVERIFIED)."),
    _d("setregid", "credential_change", "credential", False, "A process asked to set its real and effective group ids.", _SM,
       "Request, not confirmed result (UNVERIFIED)."),
    _d("capset", "capability_change", "credential", False, "A process asked to change its Linux capabilities.", _SM,
       "Request, not confirmed result (UNVERIFIED)."),
    _d("cap_check", "capability_check", "credential", False, "The kernel asked whether a process holds a capability.", _SM,
       "A permission CHECK, not a change. Very high volume and dominated by single daemons: on 1 Jan 2027 one daemon made 98% of a day's rows."),
    _d("setns", "namespace_change", "credential", False, "A process asked to enter another namespace (container or mount, network and so on).", _SM,
       "Request, not confirmed result (UNVERIFIED); the namespace kind is in the native fields."),
    _d("token_elevate", "token_elevate", "credential", False, "A Windows process token gained elevated rights.",
       "CODE-DERIVED windows-agent/src/event_serializer.cpp event_type_str",
       "Windows-only meaning; not the same event as a Linux credential change. What exactly the collector reports is UNVERIFIED."),
    # ---- memory
    _d("mmap_exec", "memory_exec_map", "memory", True, "Executable memory was mapped into a process.", _EV,
       "Normal for every loaded library; only unusual mappings matter."),
    _d("mprotect", "memory_protect", "memory", False, "A process changed the protection of memory it holds.", _SM,
       "Whether the new protection is executable is in the native fields."),
    _d("memory_exec", "memory_exec_map", "memory", True,
       "Executable memory was allocated or mapped in a Windows process (ETW threat-intelligence allocate-exec or map-exec).",
       "CODE-DERIVED windows-agent/src/etw_provider.cpp parse_ti_event",
       "Joined with Linux mmap_exec as 'executable memory appeared'; the Linux event also fires for ordinary library loads."),
    _d("thread_inject", "thread_inject", "memory", False,
       "A Windows thread had an APC queued or its context set (ETW threat-intelligence queue-APC or set-thread-context).",
       "CODE-DERIVED windows-agent/src/etw_provider.cpp parse_ti_event",
       "Windows-only meaning; the source and target process are separate in the native fields. Not the same as Linux ptrace."),
    # ---- file
    _d("openat2", "file_open", "file", True, "A file was opened through the openat2 call.", _EV,
       "Same canonical type as open; the native name says which call. A program can appear under several open calls."),
    _d("lsm_open", "file_open_hook", "file", False, "The security-module hook on file open fired.", _EV,
       "The SAME real open can also appear as open or openat2: do not add the counts."),
    _d("inode_perm", "file_permission_check", "file", False, "The security-module inode permission check fired.", _EV,
       "A check, not an access; high volume."),
    _d("read", "file_read", "file", False, "A process read from a file descriptor.", _SM,
       "The descriptor may be a file, socket or pipe; what it is, is not in this type. Very high volume."),
    _d("chmod", "file_attr_change", "file", False, "A process changed a file's permission bits.", _SM, "Request, not confirmed result (UNVERIFIED)."),
    _d("chown", "file_attr_change", "file", False, "A process changed a file's owner or group.", _SM, "Request, not confirmed result (UNVERIFIED)."),
    _d("entropy_read", "random_device_open", "file", False,
       "A process opened /dev/urandom or /dev/random.", "CODE-DERIVED agent/ebpf/src/ghost_agent.bpf.c (path test on the first 6 characters)",
       "Reads of the random device by any program (most crypto libraries); the test looks at a path prefix, so other paths starting '/dev/r' or '/dev/u' may match (UNVERIFIED)."),
    _d("perf_open", "perf_event_open", "file", False, "A process opened a performance-monitoring event.", _SM,
       "Profilers use it as well as some attack tools."),
    # ---- network
    _d("socket", "net_socket_create", "network", False, "A process created a socket.", _SM, "Before any connection; no address yet."),
    _d("bind", "net_bind", "network", False, "A process bound a socket to a local address.", _SM, ""),
    _d("listen", "net_listen", "network", True, "A process started listening for connections.", _EV, ""),
    _d("net_listen", "net_listen", "network", True, "A Windows process started listening for connections.",
       "CODE-DERIVED windows-agent/src/event_serializer.cpp event_type_str", "Joined with Linux listen; address fields differ per platform."),
    _d("accept", "net_accept", "network", False, "A process accepted an incoming connection (accept call).", _EV,
       "accept, accept4 and tcp_accept can describe the SAME connection at different observation points: do not add the counts."),
    _d("accept4", "net_accept", "network", False, "A process accepted an incoming connection (accept4 call).", _EV,
       "Same connection can also appear as accept or tcp_accept: do not add the counts."),
    _d("tcp_accept", "net_accept", "network", False, "The kernel completed an incoming TCP connection.", _EV,
       "Kernel-level view of the same kind of event as accept; do not add the counts."),
    _d("tcp_close", "net_close", "network", False, "A TCP connection was closed.", _EV, ""),
    _d("sendto", "net_send", "network", False, "A process sent data on a socket (sendto).", _EV, "Data path, not a connection event."),
    _d("sendmsg", "net_send", "network", False, "A process sent data on a socket (sendmsg).", _EV, "Data path, not a connection event."),
    _d("udp_send", "net_send", "network", False, "A UDP datagram was sent.", _EV, "Can overlap with sendto or sendmsg for the same datagram."),
    _d("recvfrom", "net_recv", "network", False, "A process received data from a socket (recvfrom).", _EV, "Data path, not a connection event."),
    _d("recvmsg", "net_recv", "network", False, "A process received data from a socket (recvmsg).", _EV,
       "Data path, not a connection event; very high volume."),
    _d("udp_recv", "net_recv", "network", False, "A UDP datagram was received.", _EV, "Can overlap with recvfrom or recvmsg."),
    _d("dns_query", "dns_query", "network", False, "A DNS query was observed.", _EV,
       "How the query is captured (kernel or parser) is UNVERIFIED; the name field may be cut."),
    _d("tls_client_hello", "net_tls_client_hello", "network", False, "A TLS client hello was parsed from traffic.",
       "CODE-DERIVED agent/rust/src/events.rs (TLS parser)", "Emitted by the agent's parser, not a kernel hook; carries destination and the hello bytes."),
    # ---- signal and descriptors
    _d("kill", "signal_send", "signal", False, "A process sent a signal to a process.", _SM, "Request, not confirmed delivery."),
    _d("tgkill", "signal_send", "signal", False, "A process sent a signal to a thread.", _SM, "Request, not confirmed delivery."),
    _d("dup2", "fd_duplicate", "signal", False, "A process duplicated a file descriptor onto another number.", _SM,
       "Ordinary in shells and daemons; meaningful only next to socket and exec events."),
    _d("dup3", "fd_duplicate", "signal", False, "A process duplicated a file descriptor onto another number (dup3).", _SM, "Same as dup2."),
    # ---- windows module and thread
    _d("thread_create", "thread_create", "module", False, "A Windows thread was created.",
       "CODE-DERIVED windows-agent/src/event_serializer.cpp event_type_str", "Not comparable with Linux clone, which may or may not be a thread."),
    _d("module_load", "module_load", "module", False, "A Windows process loaded a module (DLL or image).",
       "CODE-DERIVED windows-agent/src/event_serializer.cpp event_type_str", "No Linux counterpart event."),
    # ---- persistence
    _d("service_install", "service_install", "persistence", False, "A Windows service was installed.",
       "CODE-DERIVED windows-agent/src/event_serializer.cpp event_type_str", "Windows-only."),
    _d("scheduled_task", "scheduled_task", "persistence", False, "A Windows scheduled task was created or changed.",
       "CODE-DERIVED windows-agent/src/event_serializer.cpp event_type_str", "Windows-only; create versus change is in the native fields (UNVERIFIED)."),
    # ---- deception and self-check
    _d("canary_hit", "canary_hit", "deception", False, "A Windows decoy (canary) file or object was touched.",
       "CODE-DERIVED windows-agent/src/event_serializer.cpp event_type_str", "Windows-only."),
    _d("layer_diverge", "layer_diverge", "self_check", False, "A Windows cross-layer check found two views of the system disagreeing.",
       "CODE-DERIVED windows-agent/src/event_serializer.cpp event_type_str", "The agent's own check, not an endpoint action; what it compares is UNVERIFIED here."),
    # ---- authentication
    _d("auth_failure", "auth_failure", "auth", False, "A failed SSH password login read from the authentication log.",
       "CODE-DERIVED agent/rust/src/auth_tail.rs (type, comm sshd, daddr = source address, args = user name)",
       "Log-derived, not a kernel event. pid and uid are written as fixed 0 by the agent, so they are NOT observed values. Never exercised in the lab."),
    # ---- control records (not endpoint activity)
    _d("heartbeat", "agent_heartbeat", "control", False, "The agent reports that it is alive.",
       "CODE-DERIVED windows-agent source", "Control record, not activity; must not be counted as an observation."),
    _d("coverage_report", "agent_coverage_report", "control", False, "The Windows agent reports which sources it covers.",
       "CODE-DERIVED windows-agent source", "Control record, not activity."),
    _d("rate_limited", "agent_rate_summary", "control", False, "One record standing for many events the agent's rate limiter dropped.",
       "CODE-DERIVED agent/rust/src/ratelimit.rs take_summary", "Loss information: the dropped count is in `coalesced`; never one activity."),
    _d("telemetry_loss", "agent_loss_report", "control", True, "The agent reports events it lost (kernel ring, channel, ETW buffers, queue).",
       "CODE-DERIVED agent/rust/src/lossreport.rs and windows-agent/src/loss_report.h",
       "Carries counters, not activity. Sent only when something was lost, so silence is not evidence of no loss."),
)

DEF_BY_NATIVE: Dict[str, TypeDef] = {d.native_type: d for d in TYPE_DEFS}


def definition_for(native_type: str):
    """The contract definition of a native name the sender does not map, or None. Never invents one."""
    return DEF_BY_NATIVE.get(native_type)


def cross_platform_groups() -> Dict[str, Tuple[str, ...]]:
    """canonical type -> native names, for canonical types flagged cross_platform."""
    out: Dict[str, list] = {}
    for d in TYPE_DEFS:
        if d.cross_platform:
            out.setdefault(d.canonical_type, []).append(d.native_type)
    return {k: tuple(v) for k, v in out.items()}
