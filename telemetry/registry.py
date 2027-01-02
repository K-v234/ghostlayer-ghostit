"""Native-to-canonical event type registry and canonical field semantics (Ghost Event Contract v1, draft).

Evidence labels: CODE-DERIVED (read from source in this repo), PROJECT-AUDIT (stated in the M4.1e audit, not re-verified here),
UNVERIFIED. Nothing here is a detection claim, and nothing here changes a live path."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Optional, Tuple

CONTRACT_VERSION = "ghost.event.contract.v1-draft1"

# canonical types that the sender mapper (agent/sender/src/mapper.rs canonical_type) already produces
MAPPER_CANONICAL = ("process_exec", "process_exit", "net_connect", "file_open", "file_write", "file_rename", "file_delete")


@dataclass(frozen=True)
class NativeEvent:
    native_type: str
    platforms: Tuple[str, ...]          # ("linux",), ("windows",) or ("unverified",) when only the mapper names it
    canonical_type: Optional[str]       # None = no canonical type defined yet; the native name passes through unchanged
    mapped_by_sender: bool              # True when mapper.rs canonical_type() already maps it
    evidence: str
    note: str = ""


def _m(native, platforms, canon, ev, note=""):
    return NativeEvent(native, platforms, canon, canon is not None, ev, note)


def _u(native, platforms, ev, note=""):
    return NativeEvent(native, platforms, None, False, ev, note)


NATIVE_EVENTS = (
    # mapped today by the sender
    _m("exec", ("linux",), "process_exec", "CODE-DERIVED mapper.rs"),
    _m("execve", ("unverified",), "process_exec", "CODE-DERIVED mapper.rs"),
    _m("process_exec", ("windows",), "process_exec", "CODE-DERIVED mapper.rs"),
    _m("exit", ("linux",), "process_exit", "CODE-DERIVED mapper.rs"),
    _m("process_exit", ("windows",), "process_exit", "CODE-DERIVED mapper.rs"),
    _m("connect", ("linux",), "net_connect", "CODE-DERIVED mapper.rs"),
    _m("tcp_connect", ("linux",), "net_connect", "CODE-DERIVED mapper.rs"),
    _m("net_connect", ("windows",), "net_connect", "CODE-DERIVED mapper.rs"),
    _m("open", ("linux",), "file_open", "CODE-DERIVED mapper.rs"),
    _m("file_open", ("windows",), "file_open", "CODE-DERIVED mapper.rs"),
    _m("write", ("linux",), "file_write", "CODE-DERIVED mapper.rs; PROJECT-AUDIT platform"),
    _m("file_write", ("windows",), "file_write", "CODE-DERIVED mapper.rs"),
    _m("rename", ("linux",), "file_rename", "CODE-DERIVED mapper.rs; PROJECT-AUDIT platform"),
    _m("file_rename", ("windows",), "file_rename", "CODE-DERIVED mapper.rs; PROJECT-AUDIT platform"),
    _m("unlink", ("linux",), "file_delete", "CODE-DERIVED mapper.rs; PROJECT-AUDIT platform"),
    _m("file_delete", ("windows",), "file_delete", "CODE-DERIVED mapper.rs; PROJECT-AUDIT platform"),
    # emitted by an agent but not mapped to a canonical type yet (proposed targets are in the M4.4 plan, not decided here)
    _u("entropy_read", ("linux",), "PROJECT-AUDIT platform; name present in agent source"),
    _u("memory_exec", ("windows",), "PROJECT-AUDIT platform; name present in agent source"),
    _u("thread_inject", ("windows",), "PROJECT-AUDIT platform; name present in agent source"),
    _u("mmap_exec", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("mprotect", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("setuid", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("setgid", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("capset", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("ptrace", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("setns", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("cap_check", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("auth_failure", ("linux",), "PROJECT-AUDIT: emitted but never exercised in the lab (UNEXERCISED)"),
    _u("clone", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("bind", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("listen", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("accept", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("sendto", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("openat2", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("chmod", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("chown", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("prctl", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("fork", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("vfork", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("read", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("sendmsg", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("recvfrom", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("recvmsg", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("setreuid", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("setregid", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("lsm_open", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("socket", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("accept4", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("dup2", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("dup3", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("kill", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("tgkill", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("tcp_accept", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("tcp_close", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("udp_send", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("udp_recv", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("inode_perm", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("perf_open", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("dns_query", ("linux",), "CODE-DERIVED agent/rust/src/events.rs EventType::as_str"),
    _u("net_listen", ("windows",), "CODE-DERIVED windows-agent/src/event_serializer.cpp event_type_str"),
    _u("thread_create", ("windows",), "CODE-DERIVED windows-agent/src/event_serializer.cpp event_type_str"),
    _u("module_load", ("windows",), "CODE-DERIVED windows-agent/src/event_serializer.cpp event_type_str"),
    _u("canary_hit", ("windows",), "CODE-DERIVED windows-agent/src/event_serializer.cpp event_type_str"),
    _u("layer_diverge", ("windows",), "CODE-DERIVED windows-agent/src/event_serializer.cpp event_type_str"),
    _u("token_elevate", ("windows",), "CODE-DERIVED windows-agent/src/event_serializer.cpp event_type_str"),
    _u("service_install", ("windows",), "CODE-DERIVED windows-agent/src/event_serializer.cpp event_type_str"),
    _u("scheduled_task", ("windows",), "CODE-DERIVED windows-agent/src/event_serializer.cpp event_type_str"),
    _u("coverage_report", ("windows",), "CODE-DERIVED windows-agent source; control record, not endpoint activity"),
    _u("heartbeat", ("windows",), "CODE-DERIVED windows-agent source; control record, not endpoint activity"),
    _u("rate_limited", ("linux",), "CODE-DERIVED agent/rust/src/ratelimit.rs take_summary; DATA-DERIVED: 1,676 rows in lab capture 5",
       "a SUMMARY record that stands for many dropped events (the count is in `coalesced`; a protected-drop count may be in the path slot); it is loss information, not one activity"),
    _u("tls_client_hello", ("linux",), "CODE-DERIVED agent/rust/src/events.rs (TLS parser); DATA-DERIVED: 7 rows in lab capture 5",
       "emitted by the agent's TLS parser with daddr, dport and the hello bytes in `file`; not a kernel hook event"),
    _u("telemetry_loss", ("linux", "windows"), "CODE-DERIVED agent/rust/src/lossreport.rs and windows-agent/src/loss_report.h; carries loss counters, not activity"),
)

# Rows stored beside raw events that are NOT endpoint telemetry. Not registered as native events: no agent produces them, and they must never
# be counted as observations or fed back as such. CODE-DERIVED pipeline/server_v2.py; DATA-DERIVED: 4,222 of 10,253,605 rows in lab capture 5.
PIPELINE_ROWS = ("detection",)

BY_NATIVE = {e.native_type: e for e in NATIVE_EVENTS}


def canonical_for(native_type: str) -> str:
    """Canonical type for a native name, or the native name unchanged when none is defined (never hidden, never invented)."""
    e = BY_NATIVE.get(native_type)
    return e.canonical_type if e and e.canonical_type else native_type


@dataclass(frozen=True)
class FieldSpec:
    name: str
    unit: str
    semantics: str
    clock_or_scope: str
    known_issue: str = ""


FIELDS = (
    FieldSpec("event_id", "string", "Identity of one logical event; copies (retry, replay) share it.", "per boot or collector start"),
    FieldSpec("boot_id", "string", "Boot or collector-run scope of event_id and sequence.", "per boot"),
    FieldSpec("monotonic_sequence", "uint64", "Order of pushes within a boot; NOT identity.", "per boot"),
    FieldSpec("event_time_ns", "ns since epoch", "Producer wall-clock timestamp when supplied, otherwise the time the sender received the record.",
              "mixed: producer clock or sender receive clock",
              "CODE-DERIVED mapper.rs: the clock source is not recorded, so the two cases cannot be told apart downstream."),
    FieldSpec("monotonic_time_ns", "ns since boot", "Kernel monotonic clock (bpf_ktime_get_ns) at the event; orders events within a boot, is not wall-clock time.", "per boot",
              "CODE-DERIVED events.rs: Linux `ts` is this clock. Windows has no counterpart in the native record."),
    FieldSpec("source_platform", "string", "Platform of the producing agent.", "n/a"),
    FieldSpec("native_event_type", "string", "Exactly what the producer sent; the original is never overwritten.", "n/a"),
    FieldSpec("canonical_type", "string", "Comparable event name across platforms; equals native name when none is defined.", "n/a"),
    FieldSpec("pid", "uint32", "Process id of the acting process.", "per boot",
              "CODE-DERIVED mapper.rs: a missing pid is written as 0 (unwrap_or(0)); the wire format cannot tell missing from zero."),
    FieldSpec("process_start_time_ns", "ns", "Start time of the acting process; with pid it names the process instance.", "producer clock",
              "CODE-DERIVED mapper.rs: missing is written as 0."),
    FieldSpec("ppid", "uint32", "Parent process id.", "per boot", "CODE-DERIVED mapper.rs: missing is written as 0."),
    FieldSpec("parent_start_time_ns", "ns", "Start time of the parent; with ppid it names the parent instance.", "producer clock",
              "CODE-DERIVED mapper.rs: missing is written as 0; PROJECT-AUDIT: Windows parent often unknown."),
    FieldSpec("comm", "string", "Short process name.", "n/a", "PROJECT-AUDIT: Windows names carry .exe and mixed case; width-limited."),
    FieldSpec("exe_path", "string", "Executable path.", "n/a", "PROJECT-AUDIT: Windows path length limit (share UNVERIFIED)."),
    FieldSpec("cmdline", "string", "Command line as stored.", "n/a", "PROJECT-AUDIT: Windows command lines cut at 55 bytes; mostly empty for several programs."),
    FieldSpec("path", "string", "Target of the event: a file path, or the network destination as the agent encodes it in the same slot.", "n/a",
              "CODE-DERIVED events.rs: kernel buffer is 64 bytes, so at most 63 characters; longer paths are cut. Connect destinations are IPv4 only (AF_INET)."),
    FieldSpec("dst_addr", "string", "Destination address of a network event as text.", "n/a",
              "Linux: parsed from the path slot, IPv4 only (AF_INET); Windows: daddr, IPv4 or IPv6 text."),
    FieldSpec("dst_port", "uint16", "Destination port in host byte order.", "n/a",
              "CODE-DERIVED windows net_fields.h: Windows ports were once sent in network byte order (fixed 28 Dec 2026); Windows omits dport when 0."),
    FieldSpec("uid", "uint32", "Numeric user id where the platform has one.", "n/a", "CODE-DERIVED mapper.rs: missing is written as 0, which is also root on Linux."),
    FieldSpec("user", "string", "User name where reported.", "n/a"),
    FieldSpec("attributes", "map<string,string>", "Remaining native fields, stringified; numeric and boolean origin kept in _num and _bool.", "n/a",
              "CODE-DERIVED mapper.rs: attribute count, key and value lengths are capped; clipped values are flagged by <key>_orig_len for at most 3 keys."),
)
FIELD_BY_NAME = {f.name: f for f in FIELDS}
