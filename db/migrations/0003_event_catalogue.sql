-- Partition catalogue: one row per Parquet event file. Readers, the shipper and retention ask this table
-- instead of walking the Parquet directory tree. Events themselves live in ClickHouse (ghost_events).

CREATE TABLE event_files (
    path         text PRIMARY KEY,                 -- relative to the Parquet root, e.g. 2026/11/22/07/batch_x.parquet
    kind         text NOT NULL CHECK (kind IN ('raw', 'alert')),
    partition_hour timestamptz NOT NULL,           -- the hour directory the file was written into (UTC)
    rows         bigint NOT NULL,
    min_id       bigint,
    max_id       bigint,
    min_received bigint,                           -- epoch seconds
    max_received bigint,
    bytes        bigint NOT NULL,
    state        text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'shipped', 'failed', 'deleted')),
    attempts     integer NOT NULL DEFAULT 0,
    last_error   text,
    shipped_at   timestamptz,
    registered_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX event_files_todo_idx ON event_files (partition_hour) WHERE state IN ('pending', 'failed');
CREATE INDEX event_files_hour_idx ON event_files (partition_hour);
