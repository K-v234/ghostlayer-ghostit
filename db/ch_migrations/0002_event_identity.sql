-- Event identity from the gateway contract (Blueprint 05): stable event id, boot, sequence, and process start time (PIDs are reused).
-- Defaults keep every existing row valid; rows written before this migration carry '' / 0.
ALTER TABLE ghost_events
    ADD COLUMN IF NOT EXISTS event_uuid String DEFAULT '',
    ADD COLUMN IF NOT EXISTS boot_id String DEFAULT '',
    ADD COLUMN IF NOT EXISTS monotonic_sequence UInt64 DEFAULT 0,
    ADD COLUMN IF NOT EXISTS proc_start_ns UInt64 DEFAULT 0,
    ADD COLUMN IF NOT EXISTS parent_start_ns UInt64 DEFAULT 0;
