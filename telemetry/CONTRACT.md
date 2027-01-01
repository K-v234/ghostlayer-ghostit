# Ghost Event Contract v1 (draft 1) — M4.4-A

Status: BUILT and TESTED offline (fixtures and source parsing only). Not deployed, not imported by any live path, no detection claim, no Windows parity claim.

## What this adds
- `availability.py`: nine field states (observed, observed_zero, missing, unsupported, not_collected, truncated, partial, derived, unexercised). Only five carry a value. A zero must be declared `observed_zero`; a field without a value can never be read as a number (`number_or_none`).
- `registry.py`: every native event name found in agent source, with its canonical type (or "none yet", passed through unchanged), platform where known, and an evidence label. A test parses `agent/sender/src/mapper.rs` and fails if the registry and the sender mapper disagree. Canonical field semantics, units, clock scope and known issues.
- `record.py`: canonical record = canonical fields + an untouched deep copy of the native payload. A field the record lacks reads as MISSING.

## Findings recorded (CODE-DERIVED, mapper.rs)
- Missing pid, ppid, process start times and uid are written as 0 on the wire; the current wire format cannot tell missing from zero (uid 0 is root on Linux). The contract records this as a known issue; fixing it needs an additive sidecar (M4.4-F, separate approval).
- `event_time_ns` is the producer timestamp when supplied, otherwise the sender receive time, and the source is not recorded.
- Seven canonical types are mapped today; twelve native names (entropy_read, memory_exec, thread_inject, mmap_exec, mprotect, setuid, setgid, capset, ptrace, setns, cap_check, auth_failure) plus telemetry_loss have none yet.

## Not done here (by design)
Adapters (M4.4-B Linux, M4.4-C Windows), parity suite (D), loss accounting (E), storage/pipeline compatibility (F, blocked for approval). Platform of several names is `unverified`. Runtime facts U1 to U4 need the read-only VM verification block.

## Rollback
Delete `telemetry/`. Nothing else references it (tested).
