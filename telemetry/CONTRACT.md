# Ghost Event Contract v1 (draft 1) — M4.4-A

Status: BUILT and TESTED offline (fixtures and source parsing only). Not deployed, not imported by any live path, no detection claim, no Windows parity claim.

## What this adds
- `availability.py`: nine field states (observed, observed_zero, missing, unsupported, not_collected, truncated, partial, derived, unexercised). Only five carry a value. A zero must be declared `observed_zero`; a field without a value can never be read as a number (`number_or_none`).
- `registry.py`: every native event name found in agent source, with its canonical type (or "none yet", passed through unchanged), platform where known, and an evidence label. A test parses `agent/sender/src/mapper.rs` and fails if the registry and the sender mapper disagree. Canonical field semantics, units, clock scope and known issues.
- `record.py`: canonical record = canonical fields + an untouched deep copy of the native payload. A field the record lacks reads as MISSING.

## Findings recorded (CODE-DERIVED, mapper.rs)
- Missing pid, ppid, process start times and uid are written as 0 on the wire; the current wire format cannot tell missing from zero (uid 0 is root on Linux). The contract records this as a known issue; fixing it needs an additive sidecar (M4.4-F, separate approval).
- `event_time_ns` is the producer timestamp when supplied, otherwise the sender receive time, and the source is not recorded in the stored event. `telemetry/clock.py` (`event_time_source`) names the source from the native payload with the mapper's own rule: a positive `timestamp` is PRODUCER_WALL (the Windows sidecar renames the collector's wall-clock `ts` to it; Linux log-derived events such as auth_failure and telemetry_loss carry one), anything else is SENDER_RECEIVE (every Linux kernel event: its `ts` is the monotonic clock and is never read as wall time). The producer timestamp's unit is guessed from its magnitude by the mapper (`scale_of` reproduces it), so a value in another unit is silently read in the wrong one. It is a function, not a stored field (the v1 sidecar fixtures are unchanged); recording the source per event in storage would be a versioned schema step.
- Seven canonical types are emitted by the sender today (mapper.rs, frozen). Every other registered native name (56) now has a written definition in `telemetry/type_defs.py`: canonical type, family, semantics, evidence and a caution. That table is documentation and a test target only: the sender does not emit those names, `registry.canonical_for` still passes the native name through, and no adapter or detector reads the table. Where Linux and Windows meaning is comparable the two native names share one canonical type (executable memory mapped: `mmap_exec` and `memory_exec`; listening: `listen` and `net_listen`); everything else is platform-specific and is not artificially joined (for example `ptrace` versus `thread_inject`). Names that can describe the same real event at different observation points (`accept`, `accept4`, `tcp_accept`; `open`, `openat2`, `lsm_open`) carry a 'do not add the counts' caution. Switching the sender to emit these names is a separate step (frozen mapper.rs, needs approval).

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

## M4.4-C addition: Windows adapter (`windows_adapter.py`), offline, no agent change
Rules are CODE-DERIVED from `windows-agent/src/ghost_event.h`, `event_serializer.cpp`, `net_fields.h`, `loss_report.h`. Nothing was run on a Windows machine and no agent, audit-policy or producer was changed.
- The native struct is zero-initialised, so a 0 in pid, ppid or uid cannot be told from unset: MISSING, never a declared zero (the opposite of Linux, where the agent sends real zeros).
- `ts` is UTC wall-clock ns (so `event_time_ns` is OBSERVED on Windows); Linux `ts` is monotonic. The two platforms therefore differ in which clock they carry; this is documented, not hidden.
- No process or parent start time in the native record (UNSUPPORTED), no executable-path field (UNSUPPORTED; process_exec path-slot content is UNVERIFIED, audit U3).
- `path` is 56 bytes (55 usable) and `comm` 16; both TRUNCATED at the limit. For `process_exec` the path slot carries the arguments when they were read, so it is not treated as a path; `cmdline` is TRUNCATED at 55 bytes.
- Destination: `daddr` (IPv4 or IPv6 text) and `dport` (omitted by the agent when 0). New canonical fields `dst_addr` and `dst_port`; Linux fills them by parsing the IPv4 `a.b.c.d:port` the agent puts in the path slot (IPv6 and AF_UNIX destinations stay MISSING).
- FINDING: five event types are defined in `ghost_event.h` (`NET_ACCEPT`, `REGISTRY_SET`, `REGISTRY_DELETE`, `PIPE_CREATE`, `PIPE_CONNECT`) but `event_serializer.cpp` has no name for them, so they would serialize as type `unknown`. Whether the collector ever raises them is UNVERIFIED. Registry-based persistence telemetry is therefore not demonstrably available on Windows.
- The registry now lists 17 serialised Windows types, plus `telemetry_loss`, `coverage_report` and `heartbeat` control records.

## M4.4-D addition: semantic conformance suite (`conformance.py`, `test_conformance.py`)
Seven equivalent Linux and Windows scenarios (process start and end, file open, write, rename, delete, network connect) run through both adapters. It checks: same canonical type, comparable pid, uid, path and destination values and states, native payload round trip, no value-less field carrying a number, and a seeded fuzz run (4,000 cases per adapter) in which absent or junk pid, ppid and uid never become a number. `DIFFERENCES` lists, per field, the availability the two adapters are expected to differ by (wall clock, monotonic clock, start times, user, exe path); any other difference, or any change to a listed one, fails the suite. Semantic conformance only: one machine per platform, so no Windows parity claim.

## M4.4-E addition: loss accounting (`loss.py`)
Parses the agents' `telemetry_loss` records (Linux ring_critical, ring_standard, channel_standard; Windows events_lost, rt_buffers_lost, queue_dropped) from fields, or from the `cmdline` text when that is all the stored table keeps (found live on 25 Dec 2026). `critical_waits` is PRESSURE, not loss, and is kept apart. A counter that cannot be read is None, never 0. `Ledger` sums REPORTED loss per endpoint and boot and records any running total that falls. Because the agents send a report only when something was lost, silence is not evidence of no loss: `Ledger.status` returns UNKNOWN unless events are still arriving, and even then only NO_LOSS_REPORTED_WHILE_ALIVE. `sequence_gaps` counts gaps and duplicates in `monotonic_sequence` as DELIVERY evidence; whether kernel-ring or ETW loss leaves a gap there is UNVERIFIED. Not done here: wiring into the gateway, storage or any alert (M4.4-F, blocked), and no loss rate is claimed because none was measured.

## Process instance identity (`telemetry/entity.py`)
A bare pid is reused, so a process instance is named by a derived id `pe1-<32 hex>` from machine id, boot id, pid and process start time. All four must be observed; otherwise the result is MISSING and the note names what is absent. Linux start time is nanoseconds since boot, so it names a process only together with the boot id. Windows sends no start time today (UNSUPPORTED), so no Windows id can be derived yet. External support: Sysmon ProcessGuid, Elastic `process.entity_id` and Tetragon `exec_id` all exist for the same reason. It is a function, not a registry field, so the v1 sidecar fixtures are unchanged; promoting it to a field would be a versioned schema step.
