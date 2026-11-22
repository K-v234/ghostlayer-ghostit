CREATE TABLE ghost_events
(
    id            UInt64,
    ts            UInt64,
    received_at   UInt64,
    received_dt   DateTime('UTC') MATERIALIZED toDateTime(received_at, 'UTC'),  -- UTC: partitions/TTL must not depend on server tz
    pid           UInt32,
    ppid          UInt32,
    uid           UInt32,
    gid           UInt32,
    comm          LowCardinality(String),
    type          LowCardinality(String),
    score         UInt16,
    alert         Bool,
    reasons       String,
    file          String,
    args          String,
    flags         Int32,
    daddr         String,
    dport         UInt16,
    family        UInt16,
    clone_flags   UInt64,
    dpdp_pii_flag Bool,
    integrity     Int32,
    kind          LowCardinality(String) DEFAULT 'raw',
    host          LowCardinality(String) DEFAULT 'linux',
    agent         LowCardinality(String) DEFAULT '',
    customer_id   LowCardinality(String) DEFAULT '',
    machine_id    String DEFAULT ''
)
ENGINE = MergeTree
PARTITION BY toYYYYMMDD(received_dt)
ORDER BY (received_dt, type, id)
TTL received_dt + INTERVAL 90 DAY DELETE WHERE kind = 'raw',
    received_dt + INTERVAL 365 DAY DELETE WHERE kind = 'alert'
SETTINGS non_replicated_deduplication_window = 5000
