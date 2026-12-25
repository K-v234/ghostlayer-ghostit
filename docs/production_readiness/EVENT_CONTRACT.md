# Event identity contract v1 (WI-ID-01, partly implemented)

Evidence level of this change: **unit-tested** (Rust, C++ host test) and **cross-build checked** (mingw). Not yet run on the lab VM or PC. Nothing here is deployed.

## What is the identity of an event

`event_id` names ONE logical event. Every copy of that event (a retry, an outbox read after a restart, a replay) carries the same `event_id`. Two different events never share one.

| Source | Rule | Example |
|---|---|---|
| Linux agent (eBPF, auth tail, loss report) | `ebpf.<boot_id>.<sequence>` | `ebpf.0a1b2c3d-0000-4000-8000-123456789abc.1731` |
| Windows events from a collector that names them | `etw.<collector start ms>.<counter>`; the collector writes it into the line as `"src"` when the event is created, the sidecar turns it into the id | `etw.1777000000000.42` |
| Windows events without `src` (older collector, summaries made by the sidecar) | `etw.<boot_id>.<sequence>` | |
| Any id that would be longer than 64 bytes or has characters outside `A-Za-z0-9._-` | not used: a random UUID is used and determinism is lost for that event (never happens with the standard boot ids) | |

Why not a hash of the payload: two identical actions at different times are two events. The sequence is strictly increasing inside a boot and a restart inside the same boot continues it, so an id is never reused. A new boot (or a new collector run) changes the second part, so it is never reused across boots either.

The `monotonic_sequence` is NOT the identity. It stays new for every push, because the gateway's ordering, acknowledgement and replay window depend on it. A replayed Windows event therefore still arrives with a new sequence but with its first copy's `event_id`.

## What this fixes, and what it does not

Fixed: the sidecar used to give every pushed line a random id, so a line the collector replayed became a new, unrelated event (the 461 rows for 400 launches in the 25 Dec kill test). With `src` the copies are recognisable.

NOT fixed yet (open work items):
- The platform still STORES every copy. Dropping or collapsing copies by `event_id` in the gateway, storage writers, alerts and incidents is WI-DL-01. Until then ClickHouse can hold the same `event_id` twice, but now it can be counted and removed (`select event_id, count() ... having count() > 1`).
- Windows process-instance identity (ProcessStartKey) and linking exits to the exact instance: WI-ID-03.
- Canonical event-name mapping for both platforms: WI-ID-04. Tenant/endpoint mismatch quarantine: WI-ID-05. Old schema fixtures: WI-ID-06.
- A collector that was running before this change sends no `src`; its lines get the normal id until it is updated. Either program can be updated first.

## Fields (from `gateway/proto/ingest.proto`, unchanged)

`schema_version`, `tenant_id`/`endpoint_id`/`agent_identity` (set by the gateway from the certificate), `event_id`, `boot_id`, `monotonic_sequence`, `event_time_ns`, `ingest_time_ns` (gateway), `source_platform`, `event_type`, `priority`, process identity (pid, start time, ppid, parent start time, comm, exe, cmdline), user, attributes. Downstream the unique key of an event is (`tenant_id`, `endpoint_id`, `event_id`): the same `event_id` string on two endpoints is two events.

## Tests

| Test | Proves |
|---|---|
| `outbox::event_identity_tests` (agent/sender) | id format and length; identical payloads get different ids; retry and restart keep ids; no reuse after restart; sensor namespaces and boots differ; overlong boot falls back; source key kept on every copy, bad keys ignored |
| `winsidecar::tests::a_replayed_line_keeps_its_event_id...` | a line sent twice with the same `src` is stored twice with one `event_id` and two sequences; a line without `src` gets the outbox id |
| `winsidecar::tests::source_id_becomes_the_event_id...` | empty, spaced, non-string, oversize and missing `src` are refused (the empty case failed before it was fixed) |
| `windows-agent/tests/test_source_stamp.cpp` | stamp format; replay keeps its name and uses no number; two runs never share a name; 4 threads x 5000 events give 20,000 distinct names |
| mingw cross build of `GhostITAgent.exe` | the collector change compiles. The socket and thread code is NOT run here |

Not tested: the collector on Windows, a kill/replay run with `src` on the lab PC, upgrade order on a live install. The lab check (owner window) is `scripts/windows/test_sidecar_ack.ps1`, then count rows per `event_id`.

## De-duplication rule (WI-DL-01, partly implemented)

A consumer decides "I have seen this event" with the key **tenant / endpoint / event_id** (`lanes/seen_journal.py: event_key`), never the bare id. Tenant and endpoint come from the client certificate (the gateway sets them), so an agent cannot choose them. Before this change the key was the bare id, so two endpoints that produced the same id would have lost a real event silently; with the Windows names (`etw.<start ms>.<n>`) that is unlikely but possible in a fleet.

Where it applies: the raw archive writer (the path that feeds Parquet and ClickHouse) and the detection/lane `TopicSource`. Both drop the repeat before it is stored or analysed and count it. The raw archive writer counts per endpoint (`stats["duplicates_by_endpoint"]`, up to 1,000 endpoints) so a replay storm is visible.

Limits (stated, not hidden):
- The memory is the newest `GHOST_ARCHIVE_SEEN_CAP` events (default 200,000) and the same number in a journal file that survives restarts. A repeat that arrives after more than that many other events have been written is stored again. The cap must exceed an endpoint's peak events per replay window; the real size comes from the load curves of WI-DL-04. At the 25 Dec heavy-load rate (about 80,000 events a minute from one host) 200,000 is about 2.5 minutes.
- The journal written before this change holds bare ids. After the first restart on the new code those entries no longer match, so repeats of events older than the restart are not recognised once. The window refills from then on.
- `TopicSource` keeps its 50,000-event memory in RAM only (it does not survive a restart): it protects the detection and lane consumers from a short burst, not from a long replay.
- Alert, incident and graph consumers are NOT yet covered (WI-DL-01 continues; WI-CA-02 for the graph).
- ClickHouse itself is not made unique: rows already stored keep their duplicates. To measure: `select tenant, endpoint, event_uuid, count() from ... having count() > 1` once the endpoint column exists, or per machine: `select machine_id, event_uuid, count() c from ghostit.ghost_events where event_uuid != '' group by machine_id, event_uuid having c > 1`.

Tests: `lanes/test_raw_archive_writer.py` (new checks: same id on two endpoints and two tenants all kept; 100 copies leave one row and 99 counted; the journal recognises the event after a restart; the bounded window forgets after the cap), run with the existing 24 checks: 29 pass. `lanes/test_seen_journal.py` 8, `lanes/test_lanes.py`, `test_event_identity.py`, `test_storage_filter.py`, `test_archive_writer.py` (28), `test_ransomware_lane.py`, `detection/test_shed_alert.py` (12) and `test_supplemental_topic.py` still pass. Not run: the live broker, the sink into ClickHouse, a restart of the real container.

## Canonical event names (WI-ID-04)

`event_type` on the wire is exactly what the producer sent (Linux `exec`, `connect`; Windows `process_exec`). The sender mapper adds the attribute `canonical_type` so a consumer can treat both platforms alike: `exec`/`execve`/`process_exec` -> `process_exec`; `exit`/`process_exit` -> `process_exit`; `connect`/`tcp_connect`/`net_connect` -> `net_connect`; `open`/`file_open` -> `file_open`; `write`/`file_write` -> `file_write`; `rename`/`file_rename` -> `file_rename`; `unlink`/`file_delete` -> `file_delete`. Any other name is passed through unchanged. A producer cannot set `canonical_type` itself. Existing rules still read `event_type`; moving them over is a separate, tested step.

## Compatibility rules (WI-ID-06)

Field numbers and types of `Event` are frozen for schema_version 1; new fields only get new numbers; unknown fields from a newer sender are ignored. Frozen sample bytes live in `gateway/tests/fixtures/` and are decoded by the gateway test `frozen_v1_fixtures_still_decode_and_validate` and `lanes/test_schema_fixtures.py`. A breaking change needs a new `schema_version`, both versions accepted during rollout, and new fixtures added next to the old ones (never replacing them).
