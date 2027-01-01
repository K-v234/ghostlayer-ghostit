"""Frozen definitions for the Linux event-name mapping (specification sections 2 to 4). Changing anything here after results exist is a NEW version of the mapping."""
from __future__ import annotations

MAPPING_VERSION = "m43.mapping.v1"
PLATFORM = "linux"
WINDOW_S = 15.0                 # the live window width; the research caches use the same
PATH_LIMIT = 55                 # the agent path field holds 55 bytes plus a terminator: a path this long may be cut
PARTIAL_SHARE = 0.01            # more than 1 % of accepted events unusable, or at the length limit, makes a candidate PARTIALLY_OBSERVED
RATIO_TOL = 1e-9                # relative tolerance for "exact multiple of another value"
MIN_SUPPORT = 20                # windows where both values are non-zero before a relation is reported
CORR_FLAG = 0.95                # |Spearman rho| at or above this is flagged DUPLICATE_CANDIDATE (descriptive only)
ENTROPY_PATHS = ("/dev/urandom", "/dev/random")     # exact paths; the agent probe matches only the first letters after /dev/

# native event names (Linux agent)
WRITE, RENAME, UNLINK, ENTROPY = "write", "rename", "unlink", "entropy_read"

# (name, native types, unit, diagnostic, v1 feature it is compared with, definition)
CANDIDATES = (
    ("m43_write_rate", (WRITE,), "events per minute", False, "file_write_rate", "count of write events whose path is non-empty / 0.25 min"),
    ("m43_write_unresolved_rate", (WRITE,), "events per minute", True, "file_write_rate", "count of write events whose path is empty / 0.25 min; diagnostic, never merged into m43_write_rate"),
    ("m43_rename_rate", (RENAME,), "events per minute", False, "file_write_rate", "count of rename events / 0.25 min (the path is the destination name only)"),
    ("m43_unlink_rate", (UNLINK,), "events per minute", False, "file_write_rate", "count of unlink events / 0.25 min (no unlinkat probe exists)"),
    ("m43_unique_ext_writes", (WRITE, RENAME), "distinct sensitive extensions per entity per 15 s window (raw count, not scaled)", False, "unique_file_ext_writes",
     "distinct members of the live SENSITIVE_EXTENSIONS among write (path non-empty) and rename (new name) paths in the window"),
    ("m43_ext_ratio", (WRITE, RENAME), "ratio 0..1 (a proxy, NOT an entropy measure)", False, "file_entropy_delta",
     "distinct sensitive extensions / (write-with-path + rename-with-path events), floor 1"),
    ("m43_entropy_open_rate", (ENTROPY,), "events per hour (x 240, extrapolated from 15 s)", False, "entropy_read_rate",
     "count of entropy_read events whose path is exactly /dev/urandom or /dev/random x 240"),
)
NAMES = tuple(c[0] for c in CANDIDATES)
DIAGNOSTIC = frozenset(c[0] for c in CANDIDATES if c[3])
V1_PAIR = {c[0]: c[4] for c in CANDIDATES}
UNIT = {c[0]: c[2] for c in CANDIDATES}
DEFINITION = {c[0]: c[5] for c in CANDIDATES}
