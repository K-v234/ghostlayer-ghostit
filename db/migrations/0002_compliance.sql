-- DPDP compliance records: consent, breach notification (72h SLA), erasure audit trail.
-- Moved from the incidents DuckDB file so every service uses one store.

CREATE TABLE consent_records (
    consent_id  text PRIMARY KEY,
    customer_id text NOT NULL,
    entity      text NOT NULL,
    purpose     text NOT NULL,
    granted     boolean NOT NULL,
    granted_at  timestamptz NOT NULL,
    expires_at  timestamptz,
    revoked_at  timestamptz
);
CREATE INDEX consent_customer_idx ON consent_records (customer_id, purpose, granted_at DESC);

CREATE TABLE breach_records (
    breach_id        text PRIMARY KEY,
    incident_id      text NOT NULL,
    customer_id      text NOT NULL,
    dpo_email        text NOT NULL,
    detected_at      timestamptz NOT NULL,
    notified_at      timestamptz,
    notification_due timestamptz NOT NULL,
    severity         text NOT NULL,
    summary          text NOT NULL,
    notified         boolean NOT NULL DEFAULT false
);
CREATE INDEX breach_pending_idx  ON breach_records (notification_due) WHERE NOT notified;
CREATE INDEX breach_customer_idx ON breach_records (customer_id);

CREATE TABLE erasure_records (
    erasure_id   text PRIMARY KEY,
    customer_id  text NOT NULL,
    requested_at timestamptz NOT NULL,
    completed_at timestamptz,
    rows_deleted integer NOT NULL DEFAULT 0,
    status       text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'complete', 'failed'))
);
CREATE INDEX erasure_customer_idx ON erasure_records (customer_id);
