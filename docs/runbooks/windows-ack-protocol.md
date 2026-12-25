# Windows collector to sidecar: acknowledged delivery (WIN-07)

**Problem.** The C++ collector used to treat a successful `send()` on the loopback socket as "delivered". Bytes sitting in the socket buffer when the sidecar died, a refused outbox write, or a collapse count held in memory were lost without anyone noticing.

**Protocol (version 1).** Lines starting with `#` are protocol, never events.

| direction | line | meaning |
|---|---|---|
| collector to sidecar | `#HELLO v1` | sent right after the key line |
| sidecar to collector | `#READY v1` | answer to `#HELLO` only; an old sidecar stays silent |
| sidecar to collector | `#ACK <n>` | the first n event lines of this connection are in the sidecar outbox |

Event lines are counted from 1 on every connection. Heartbeats, the key line and `#` lines are not counted. A line that is not an event (invalid JSON) counts as handled so both sides stay in step.

**Collector** (`windows-agent/src/ack_window.h`, `pipeline_forwarder.cpp`): keeps every sent line in a window until it is acknowledged. When the connection ends for any reason (send error, sidecar closed the socket, no acknowledgement for 15 s, service stop) the unconfirmed lines are written to the offline buffer and replayed after the next connection. The window holds at most 20,000 events or 32 MB; beyond that new events go straight to the offline buffer instead of being sent. The replay of the offline buffer waits for acknowledgements, no longer holds the buffer lock while it runs (the ETW thread used to block), and a half-finished replay survives a crash as `ghost_offline_buffer.jsonl.flush`. While the sidecar is away the collector retries every 5 s (it used to be 30 s).

**Sidecar** (`agent/winsidecar/src/lib.rs`): acknowledges only after the outbox write succeeded. A line that is only a count inside the collapse step (repeated writes to one file) is not acknowledged until its summary is stored; a timer stores summaries on quiet connections. If the outbox refuses a write, nothing more is acknowledged on that connection, so the collector times out and replays.

**What "acknowledged" means.** The event is in the sidecar's outbox file: it survives the sidecar crashing or being stopped. The outbox is fsynced every 50 ms (critical events at once), so a power cut can still lose up to 50 ms of the newest events. This is the same guarantee the Linux agent has.

**Guarantee.** At least once. A sidecar that dies after storing an event but before its acknowledgement arrives causes one duplicate on replay (bounded by the events in flight, in tests 0 to a few dozen); it never causes a loss.

**Mixed versions.** New sidecar with old collector: the sidecar never writes to the socket, behaviour is unchanged. New collector with old sidecar: the old sidecar counts `#HELLO` as one invalid line and stays silent; after 1 s the collector works as before (send and forget). Either side can be updated first.

**Tests.**
- `cd agent/winsidecar && cargo test` (tracker rules, handshake, held counts, kill and replay over TCP).
- `g++ -std=c++17 -I windows-agent/src windows-agent/tests/test_ack_window.cpp -o /tmp/t && /tmp/t`
- Cross-language with a real `kill -9`: `(cd agent/winsidecar && cargo build --examples)`, then `g++ -std=c++17 -O1 -I windows-agent/src windows-agent/tests/ack_protocol_harness.cpp -o /tmp/ackh && /tmp/ackh agent/winsidecar/target/debug/examples/ack_server agent/winsidecar/target/debug/examples/ack_dump 16`.
- Live on Windows: `scripts/windows/test_sidecar_ack.ps1` (kills the sidecar mid-stream, then counts marked events on the platform).

**Not covered.** The collector's socket and thread code only runs on Windows: it is compile-checked here and proven by the live test above. Events the collector never receives from ETW (kernel buffer overflow) are a different problem.

**Rollback.** `update_agent.ps1` keeps `<name>.exe.prev` for both programs; either can go back alone.

## Sidecar key (WIN-05, WIN-06)

The sidecar listens on loopback only, but without a key any local process could send it events. `ghostit-winsidecar` now reads its key from `GHOST_SIDECAR_KEY` (the value) or `GHOST_SIDECAR_KEY_FILE` (a file; an unreadable or empty file is an error, never "no key"). With `GHOST_SIDECAR_REQUIRE_KEY=1` it refuses to start without a key of at least 16 characters; without a key it still starts but prints a warning on every start.

`scripts/windows/register_tasks.ps1` creates `C:\ProgramData\GhostIT\sidecar.key` (64 random hex characters, limited to SYSTEM and Administrators, kept if it already exists) and writes `GHOST_SIDECAR_KEY_FILE` and `GHOST_SIDECAR_REQUIRE_KEY=1` into the sidecar launcher. The collector reads the same file first (before `api_key` in `ghost_config.ini`) and sends it as its first line. `-NoSidecarKey` skips all of it.

A machine registered before this change (the lab PC) keeps working unchanged. To turn it on there: create the key file the same way, add the two lines to `run-sidecar.cmd`, then update both programs (new collector first or together; an old collector sends the ini key, which will not match).
