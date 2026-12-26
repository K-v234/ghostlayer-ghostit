-- WI-PL-02: when a file last failed, so retries back off (with jitter) instead of hitting a sick ClickHouse every 30 s.
ALTER TABLE event_files ADD COLUMN IF NOT EXISTS last_attempt_at timestamptz;
