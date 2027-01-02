"""Process instance identity (offline). Sysmon (ProcessGuid), Elastic (process.entity_id) and Tetragon (exec_id) all give one stable id per process
INSTANCE, because a bare pid is reused. Here the id is DERIVED from four facts that must all be observed: machine id, boot id, pid and process
start time. If any is missing the result is MISSING and names which, never a guess. It is a function, not a registry field, so the frozen v1
sidecar fixtures are unaffected; promoting it to a field is a later, versioned step.
Linux: start time is nanoseconds since boot, so it identifies a process only together with the boot id. Windows: no start time is sent today (UNSUPPORTED)
so no Windows id can be derived until the agent supplies one."""
from __future__ import annotations

import hashlib
from typing import List, Optional

from .availability import Availability as A, Field
from .record import CanonicalRecord

VERSION = "pe1"


def _mk(machine_id: str, boot_id: str, pid: int, start_ns: int) -> str:
    raw = "%s|%s|%d|%d" % (machine_id, boot_id, pid, start_ns)
    return "%s-%s" % (VERSION, hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32])


def _is_id(v) -> bool:
    return isinstance(v, str) and v != ""


def _is_pos_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v > 0


def process_entity_id(rec: CanonicalRecord, machine_id: Optional[str], boot_id: Optional[str] = None, *, parent: bool = False) -> Field:
    """Id of the acting process (or its parent with parent=True). boot_id may come from the record's own boot_id field or the argument."""
    pid_f = rec.get("ppid" if parent else "pid")
    st_f = rec.get("parent_start_time_ns" if parent else "process_start_time_ns")
    boot = boot_id if _is_id(boot_id) else (rec.get("boot_id").value if rec.get("boot_id").has_value else None)
    missing: List[str] = []
    if not _is_id(machine_id):
        missing.append("machine_id")
    if not _is_id(boot):
        missing.append("boot_id")
    if not pid_f.has_value or not _is_pos_int(pid_f.value):
        missing.append("ppid" if parent else "pid")
    if not st_f.has_value or not _is_pos_int(st_f.value):
        missing.append("%s (%s)" % ("parent_start_time_ns" if parent else "process_start_time_ns", st_f.state.value))
    if missing:
        return Field(A.MISSING, None, provenance="derived", note="cannot derive: " + ", ".join(missing))
    return Field(A.DERIVED, _mk(machine_id, boot, pid_f.value, st_f.value), provenance="derived",
                 note="derived from machine_id, boot_id, %s, %s" % ("ppid" if parent else "pid", "parent_start_time_ns" if parent else "process_start_time_ns"))
