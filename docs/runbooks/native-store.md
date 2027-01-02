# Native payload store (Ghost Event Contract v1), off by default

What it is: the raw archive writer (`lanes/raw_archive_writer.py`) can keep each event's native attributes (the agent's own field names and
values, as the gateway received them) next to the Parquet archive, so fields that the archive schema drops (for example Windows
`start_time_ns`, Linux fields outside the table) stay recoverable. Each record carries the join key (`tenant_id`, `endpoint_id`,
`event_id`), `event_type`, `boot_id`, `monotonic_sequence` and `native` (string map). Offline, `telemetry.sidecar.to_sidecar` turns a
record into the canonical sidecar form.

Switch: set `GHOST_NATIVE_STORE_DIR` on `ghostit-archive-writer-raw` (unset = off, the default). Use a directory OUTSIDE the archive root
(`/data/parquet`), for example `/data/native`; a directory inside the root is refused with an error in the log. Files are gzip JSON lines,
`<dir>/YYYY/MM/DD/HH/native_<ms>_<pid>_<n>.jsonl.gz`, never `.parquet`, so no Parquet glob reads them (a different schema there would break
DuckDB reads; see the execution log, 2 Jan 2027).

Guards: best effort (a failure is counted in `native_errors` and never blocks the archive or the Kafka commit); written only after the
Parquet file exists, so a crash between the two can leave a batch without native records (count `native_rows` against `rows`); stops when
free disk is below `GHOST_NATIVE_MIN_FREE_BYTES` (default 5 GiB, counted in `native_skipped_disk`); a payload over 64 KiB is stored as
`truncated: true` with its size, never cut.

Before enabling on a lab machine (owner step): check free disk and volume. The Linux lab VM stores about 23 million events a day; the native
payload adds one gzip line per event. Measure a few minutes first and look at the `native_*` counters in the writer's stats line.
Retention and deletion are NOT implemented: old days must be removed by an operator. Not enabled anywhere by this change.
