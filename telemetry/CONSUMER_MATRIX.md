# Live feature extractor consumption (Phase 3 measurement, static reading)

Status: CODE-DERIVED from `detection/behavioral/features.py` at main `caeccef` (features.py hash unchanged from the frozen table) (frozen, unchanged). Produced by `python3 -m telemetry.consumer_matrix`. It shows what the code can consume, not what any capture contained. No detection behaviour is changed and no detection-quality claim is made.

## Result
Of 72 registered native event types, the live 17-feature extractor consumes 13: exec, process_exec, connect, net_connect, open (only with a write flag), file_write, auth_failure, setuid, setgid, capset, ptrace, mmap_exec, mprotect. The other 57 are not read by it.

## Mismatches that matter (each is a candidate root cause, none is a fix)
| Area | Finding | Label |
|---|---|---|
| Linux file activity | `write`, `rename`, `unlink` and `entropy_read` are emitted by the agent but not consumed; Linux file features see only `open` events that carry a write flag | CODE-DERIVED; agrees with M4.1a/M4.1e |
| Linux network | `tcp_connect` is not in the extractor's connect list (`connect` and `net_connect` only) | CODE-DERIVED; whether `tcp_connect` reaches the extractor in the lab is UNVERIFIED (U2) |
| Windows | `file_open`, `file_rename`, `file_delete`, `memory_exec`, `thread_inject` are serialised but not consumed | CODE-DERIVED; agrees with M4.1e |
| Event key | the extractor reads the key `type`; the Linux agent serialises `event_type` (the Windows agent serialises `type`); the conversion between is outside this tool | UNVERIFIED |
| Canonical names | the extractor reads native names, never the sender's `canonical_type` attribute, so the sender mapping does not help it | CODE-DERIVED |
| Shadow-copy feature | matches the exact lower-case names vssadmin, wmic, bcdedit on `comm`; Windows `comm` is stored as upper/mixed case with `.exe` (M4.0 REPLAY), so it cannot match | CODE-DERIVED plus REPLAY |
| Control records | `telemetry_loss`, `heartbeat`, `coverage_report` are correctly not features | by design |

## Use
A fix that adds consumption must be a separate, approved change to a frozen file, measured against the replay digests (M4.1b/c approach). This table names where to look first; it does not show that adding a consumer improves detection (principle 16).

## Rollback
Delete `telemetry/consumer_matrix.py`, its test and this file.
