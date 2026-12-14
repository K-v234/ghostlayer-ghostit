-- Isolation proposals: a machine is isolated only after a named human approves a recorded proposal.
-- A proposal comes from the incident bridge, from the GCRF engine (compromise diagnosis) or from an operator.
-- The row is the audit trail from the cause (incident, diagnosis) through the decision and approver to the result.
CREATE TABLE isolation_proposals (
    proposal_id  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    text NOT NULL,
    endpoint_id  text NOT NULL,
    incident_id  text,
    source       text NOT NULL CHECK (source IN ('incident', 'engine', 'operator')),
    severity     text NOT NULL DEFAULT '',
    reason       text NOT NULL DEFAULT '',
    evidence     jsonb NOT NULL DEFAULT '{}',
    status       text NOT NULL DEFAULT 'pending' CHECK (status IN
        ('pending', 'approved', 'denied', 'executing', 'executed', 'simulated', 'failed', 'expired', 'cancelled')),
    requested_by text NOT NULL,
    created_at   timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    decided_by   text,
    decided_at   timestamptz,
    decision_note text NOT NULL DEFAULT '',
    recovery_id  text,
    result       jsonb NOT NULL DEFAULT '{}',
    finished_at  timestamptz,
    FOREIGN KEY (tenant_id, endpoint_id) REFERENCES endpoints (tenant_id, endpoint_id)
);
-- one open proposal per endpoint, and one proposal per incident ever (a denied incident is not proposed again)
CREATE UNIQUE INDEX isolation_proposals_open_idx ON isolation_proposals (tenant_id, endpoint_id)
    WHERE status IN ('pending', 'approved', 'executing');
CREATE UNIQUE INDEX isolation_proposals_incident_idx ON isolation_proposals (incident_id) WHERE incident_id IS NOT NULL;
CREATE INDEX isolation_proposals_recent_idx ON isolation_proposals (created_at DESC);
