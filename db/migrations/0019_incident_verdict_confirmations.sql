-- A benign verdict (false_positive, benign_admin_activity) on an alerted incident becomes a training label only after a SECOND, different person confirms it
-- (model_pipeline/gie/feedback.py). One row per confirming person; a new verdict on the incident clears its confirmations (gcrf/incident_verdicts.py).
CREATE TABLE IF NOT EXISTS incident_verdict_confirmations (
    incident_id  text NOT NULL REFERENCES incident_verdicts (incident_id) ON DELETE CASCADE,
    tenant_id    text NOT NULL,
    confirmed_by text NOT NULL CHECK (confirmed_by <> ''),
    confirmed_at timestamptz NOT NULL DEFAULT now(),
    note         text NOT NULL DEFAULT '',
    PRIMARY KEY (incident_id, confirmed_by)
);
CREATE INDEX IF NOT EXISTS incident_verdict_confirmations_tenant_idx ON incident_verdict_confirmations (tenant_id, confirmed_at DESC);
