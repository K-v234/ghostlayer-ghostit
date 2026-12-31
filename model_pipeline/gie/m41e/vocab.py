"""What the 17-feature extractor accepts, and which other event names the agents really send for the same behaviour.

`ACCEPTED` is read from the live extractor's own constants at run time (see view.v1_module); this file adds only the agent event names found in the verified telemetry
audit. Every candidate carries an evidence label. A candidate is a SIGNAL THAT EXISTS UNDER ANOTHER NAME, not a claim that it would measure the feature correctly."""
from __future__ import annotations

PLATFORMS = ("linux", "windows")
WINDOW_S = 15.0                 # the live window width (features.py default; the research caches use the same)
PATH_LIMIT = 55                 # agent path field holds 55 bytes plus a terminator (windows-agent ghost_event.h path[56]); a path this long may be cut
PARTIAL_SHARE = 0.01            # fixed before any run: more than 1 % of usable events missing a field, or at the length limit, makes a feature PARTIALLY_OBSERVED
RATIO_TOL = 1e-9                # relative tolerance for "exact multiple of another feature"
MIN_SUPPORT = 20                # entity-windows where both features are non-zero before an exact relation is reported
SHADOW_COMMS = ("vssadmin", "wmic", "bcdedit")   # the same list as the live extractor; the test pins it to the live file
PRIV_TYPES = ("setuid", "setgid", "capset", "ptrace")
LOLBIN_COMM_NOTE = "agent comm field is 16 bytes; Windows names carry .exe"

# feature -> event types that carry the same BEHAVIOUR under an agent name the extractor does not accept.
# (types, evidence label, note). Labels: MEASURED = counted in a lab capture export (M4.1e.1), CODE-DERIVED = read from agent source, INFERENCE = a mapping nobody has verified.
CANDIDATES = {
    "linux": {
        "file_write_rate": (("write", "rename", "unlink"), "MEASURED+CODE-DERIVED", "Linux agent reports file activity as write/rename/unlink; the extractor accepts only open with write flags"),
        "file_entropy_delta": (("write", "rename"), "MEASURED+CODE-DERIVED", "needs the written path; write events carry it from the fd cache"),
        "unique_file_ext_writes": (("write", "rename"), "MEASURED+CODE-DERIVED", "needs the written path; write events carry it from the fd cache"),
        "entropy_read_rate": (("entropy_read",), "MEASURED+CODE-DERIVED", "own event type; the extractor looks for open on /dev/urandom"),
    },
    "windows": {
        "file_write_rate": (("file_delete", "file_rename"), "MEASURED+CODE-DERIVED", "Windows reports delete and rename as their own events"),
        "file_entropy_delta": (("file_rename", "file_delete"), "MEASURED+CODE-DERIVED", "rename is the only event the agent samples entropy on; the store has no entropy column"),
        "unique_file_ext_writes": (("file_rename", "file_delete"), "MEASURED+CODE-DERIVED", "rename and delete carry paths"),
        "mmap_exec_rate": (("memory_exec",), "INFERENCE", "threat-intelligence ETW memory-exec event; not verified to mean the same as mmap(PROT_EXEC)"),
        "privilege_escalation_ct": (("token_elevate",), "CODE-DERIVED", "defined in the agent header but never produced"),
    },
}
