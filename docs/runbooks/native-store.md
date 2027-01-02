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
Retention: `GHOST_NATIVE_RETENTION_DAYS` (whole days, 1 to 3650; unset or invalid = keep everything). When set, the writer deletes native hour directories (`YYYY/MM/DD/HH`) that ended more than that many days ago, at most once an hour, and only its own `native_*.jsonl.gz` files (and their `.tmp`); other files and symlinks are never touched. Counters: `native_pruned_files`, `native_prune_errors`. The overlay `docker-compose.native-store.yml` sets 3 days (owner choice, 2 Jan 2027), so recreating the writer with it turns retention on; at about 1.2 GB a day (rough, measured over 12 minutes) that is about 3.6 GB.

## Turning it on with the overlay file (owner runs this)

`docker-compose.native-store.yml` sets `GHOST_NATIVE_STORE_DIR=/data/native` for `archive-writer-raw` only. The running stack is the union of about 70 compose files, so rebuild the list from the running container instead of typing it, and recreate only the writer:

```
cd ~/ghostlayer-ghostit
L=$(docker inspect ghostit-archive-writer-raw --format '{{index .Config.Labels "com.docker.compose.project.config_files"}}' | tr , :)
COMPOSE_FILE="$L:$PWD/docker-compose.native-store.yml" docker compose up -d --no-deps --no-build archive-writer-raw
```

Compose stops with an error before changing anything if a required variable (`GHOST_PG_PASSWORD`, `GHOST_CH_PASSWORD`) is not set in the shell or the project `.env`. Never use `--remove-orphans`. To turn it off, run the same command with `$L` alone (without the overlay). Check free disk first (`df -h /`); after an hour, look at `du -sh` of `/data/native` in the volume to see the growth rate. Retention is 3 days from the overlay; check `native_pruned_files` in the writer stats after the first hour.

## Tamper evidence (hash chain)

`GHOST_NATIVE_CHAIN=1` (set by the overlay) makes the writer add every finished native file to `/data/native/.chain/manifest.jsonl`: one line per file with its SHA-256 and a chain hash that covers the previous line. Changing, removing or reordering a line, or changing a listed file, is reported by the verifier:

`docker exec ghostit-archive-writer-raw python3 /app/lanes/native_chain.py verify /data/native` prints counts as JSON (`entries`, `chain_breaks`, `files_ok`, `files_changed`, `files_missing`, `unlisted`, `unreadable_lines`, `segments`, `head`, `ok`); exit code 0 only when the chain is intact and no listed file that still exists has changed.

Read it this way:
- `files_missing` is expected for hours removed by retention; it is not tampering by itself.
- `unlisted` files are native files with no line (a crash between the file and its line, or the chain turned on later).
- `segments` above 1 means the manifest tail was unreadable once and a new segment was started, visibly.
- The chain cannot tell that the LAST lines were cut off, or that the whole manifest was replaced by another valid chain. To make that visible, copy `native_chain_head` from the writer stats line somewhere the writer cannot write (a ticket, another host) now and then, and compare it with `head` from the verifier later.
- It is not a signature (no key). Someone who can rewrite the manifest and the files together can build a new consistent chain. It says nothing about events the agent never sent.
- The manifest is not pruned by retention; it grows by one short line per native file (a few thousand lines a day).

