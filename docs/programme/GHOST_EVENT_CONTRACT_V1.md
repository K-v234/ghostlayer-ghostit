# Ghost Event Contract v1 (PROPOSED)

Status: DRAFT design. No code, no schema change, no agent change. Extends, does not replace, `docs/production_readiness/EVENT_CONTRACT.md` (event identity) and `gateway/proto/ingest.proto`.
Explanation first (directive rule): this is a description of what a canonical event must carry and how absence is expressed. Implementation needs a separate approved PR.

## 1. Purpose
One canonical view of an event so that detectors, features and evidence can say what was observed, what was absent, and why. It is built from the agent events that exist today. It invents no telemetry.

## 2. Envelope
| Field | Meaning | Source today |
|---|---|---|
| event_uuid, machine_id, boot_id, monotonic_sequence | identity (already defined) | EVENT_CONTRACT.md |
| ts, received_at | agent time vs platform time | store columns |
| platform | linux or windows, never pooled | host/agent |
| native_type | the agent's own event name, kept unchanged | `type` |
| native_fields | pid, ppid, uid, comm, file, args, flags, daddr, dport and others exactly as sent | store columns |
| canonical_class | process_start, network_connect, file_write, file_delete, file_rename, file_open, privilege_change, memory_exec, auth_failure, sensor_health, detection | mapping table (section 4) |
| provenance | agent build, collector (eBPF, ETW, auth-log tail), lane | agent/lane metadata, UNVERIFIED where not carried |

## 3. Absence vocabulary (mandatory)
A field or feature input is one of: PRESENT; GENUINE_ZERO (the check could run and found nothing); MISSING (expected, not delivered); UNSUPPORTED (platform cannot produce it); NOT_COLLECTED (producer not built); TRUNCATED (value at a known width limit, e.g. 55-byte path); PARTIAL (some events lack it); DERIVED (computed from another field or a constant). These map to the five observability states already built offline in PR #285: AVAILABLE_ZERO, AVAILABLE_NONZERO, UNAVAILABLE, PARTIALLY_OBSERVED, DERIVED_OR_DUPLICATED.
Rule: missing is never zero. A consumer must not treat UNSUPPORTED, NOT_COLLECTED or MISSING as benign.

## 4. Native-to-canonical mapping (from measured captures)
| canonical_class | Linux native types | Windows native types | Note |
|---|---|---|---|
| process_start | exec | process_exec | Windows `file` and `args` both hold the command line (MEASURED, 100%) |
| network_connect | connect | net_connect | Windows daddr 0% before 29 Dec in the store (MEASURED) |
| file_write | write, open with write flags | file_write | Linux `file_write` name absent (MEASURED) |
| file_rename / file_delete | rename, unlink | file_rename, file_delete | both ignored by the live feature extractor |
| privilege_change | setuid, setgid, capset, ptrace | token_elevate | token_elevate: zero events in capture |
| memory_exec | mmap_exec, mprotect | memory_exec | Windows zero in capture |
| auth_failure | auth_failure | none | none in capture; sshd inactive on lab VM |

## 5. Constraints
Native fields are never rewritten. Path width limit 55 bytes is recorded as TRUNCATED, not fixed here. OCSF is a reference for naming only; no OCSF dependency. The live 17-feature vector is locked and untouched.

## 6. Open items
U1 store path trace; U5 whether `flags` reach the live topic (needs broker credentials from the owner); Windows field fixes wait for the test capture.
