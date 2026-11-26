ALTER TABLE ghost_events ADD INDEX IF NOT EXISTS idx_event_id id TYPE minmax GRANULARITY 1
