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

## M4.4-B addition: Linux adapter (`linux_adapter.py`)
Pure offline function from the agent's GhostEvent JSON to a `CanonicalRecord`. Rules are CODE-DERIVED from `agent/rust/src/events.rs`:
- start times of 0 mean "unknown" in the agent, so they become MISSING, not a start time; a genuine 0 pid/uid/ppid (sent by the agent) is `observed_zero`.
- `path` is a 64-byte kernel buffer: 63 characters or more is TRUNCATED.
- `cmdline` exists on exec only (NOT_COLLECTED if the optional capture missed it, UNSUPPORTED on other types); `exe` is resolved only when the task name is all digits; `user` is UNSUPPORTED (uid only).
- Linux `ts` is the kernel monotonic clock, not wall time: new canonical field `monotonic_time_ns`; `event_time_ns` is NOT_COLLECTED in the agent record (the sender supplies receive time).
- The registry now lists all 48 event types the Linux agent can emit (CODE-DERIVED); only 8 are mapped to a canonical type by the sender. Extra native fields (entropy, coalesced, flags, ...) stay in the native payload.
Not verified at runtime: what the Linux agent actually sent in the lab (U2 type histogram).
