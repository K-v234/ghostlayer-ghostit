-- What an erasure actually did, store by store (rows removed, what was not reached). The legal record says more than "complete".
ALTER TABLE erasure_records ADD COLUMN IF NOT EXISTS detail jsonb NOT NULL DEFAULT '{}'::jsonb;
