# Storage and disk

First look: `df -h /`, `docker system df`, `du -sh /var/lib/docker/volumes/* 2>/dev/null | sort -h | tail` (as root).

## Disk space low or critical (`ghostit-disk-free-20pct`, `ghostit-disk-free-10pct`) and Redpanda disk below 15 percent (`ghostit-redpanda-disk`)
Redpanda and ClickHouse stop working when the disk fills (0 percent). At 20 percent plan cleanup; at 10 percent act now.
1. Find the biggest consumers with the commands above.
2. Candidates: old rollback images (`docker images`, only the `:pre-pNNN` tags you no longer need), unused build cache (`docker builder prune`, read what it removes first), old certificate rollback folders, the Parquet archive and Redpanda topic retention, ClickHouse TTL.
3. Never delete volumes or database files by hand. Never `docker volume prune`.
4. Grow the VM disk if cleanup is not enough.

## Parquet storage exceeds 200GB (`ghostit-parquet-200gb`)
A planning trigger for the DuckDB migration, not an outage. Record the date in the tracker and review retention for the archive.

## P99 query latency on /events/history exceeds 50ms (`ghostit-query-p99-50ms`)
Also a planning trigger for the DuckDB migration (held for 24 hours before it fires). Check whether the load comes from one tenant or a missing time bound on queries.

## ClickHouse rejected inserts (`ghostit-ch-rejected-inserts`)
Events are being refused and may be lost from storage (they stay in Redpanda while retention lasts). `docker logs --tail 100 ghostlayer-ghostit-clickhouse-1`; look for "too many parts", memory or disk errors. Fix the cause (disk, parts below), then confirm events return: see service-state.md, "No events stored".

## ClickHouse partition has many parts (`ghostit-ch-parts`)
Inserts are too small or too frequent, or merges are behind. It becomes "rejected inserts" if ignored. Check CPU and disk, wait for merges to catch up, and review batch sizes of the writer that feeds the table named in the alert.
