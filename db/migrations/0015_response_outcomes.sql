-- Outcome memory: one row per response case, from the cause to what finally happened and whether it was right.
--   features      what the system saw when it proposed (technique, severity, confidence, sources, diagnosis)
--   decision/why  who decided, and a plain-language reason that is rebuilt from the facts at every step
--   command_ids / verification / fencing_token   the commands that were sent and the witnesses that proved the result
--   verdict       a named human's judgement afterwards (true_positive / false_positive / unknown): the label later decisions and learning use
-- One row per isolation proposal; kind leaves room for other kinds of response later.
CREATE TABLE response_outcomes (
    outcome_id    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    kind          text NOT NULL DEFAULT 'isolation' CHECK (kind IN ('isolation')),
    tenant_id     text NOT NULL,
    endpoint_id   text NOT NULL,
    proposal_id   uuid NOT NULL UNIQUE REFERENCES isolation_proposals (proposal_id),
    incident_id   text,
    trigger       text NOT NULL CHECK (trigger IN ('incident', 'engine', 'operator')),
    features      jsonb NOT NULL DEFAULT '{}',
    decision      text CHECK (decision IN ('isolate', 'deny')),
    decided_by    text,
    decided_at    timestamptz,
    why           text NOT NULL DEFAULT '',
    recovery_id   text,
    fencing_token bigint,
    command_ids   jsonb NOT NULL DEFAULT '[]',
    verification  jsonb NOT NULL DEFAULT '{}',
    outcome       text NOT NULL DEFAULT 'pending' CHECK (outcome IN
        ('pending', 'denied', 'expired', 'cancelled', 'simulated', 'failed', 'isolated', 'released')),
    isolated_at   timestamptz,
    released_at   timestamptz,
    released_by   text,
    verdict       text CHECK (verdict IN ('true_positive', 'false_positive', 'unknown')),
    verdict_by    text,
    verdict_at    timestamptz,
    verdict_note  text NOT NULL DEFAULT '',
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX response_outcomes_tenant_idx    ON response_outcomes (tenant_id, created_at DESC);
CREATE INDEX response_outcomes_technique_idx ON response_outcomes (tenant_id, (features ->> 'technique'));
CREATE INDEX response_outcomes_endpoint_idx  ON response_outcomes (tenant_id, endpoint_id, created_at DESC);

-- proposals that already exist become cases (what the proposal row knows; a release is recognised from the audit trail)
INSERT INTO response_outcomes (tenant_id, endpoint_id, proposal_id, incident_id, trigger, features, decision, decided_by, decided_at, why,
                               recovery_id, outcome, isolated_at, released_at, created_at)
SELECT p.tenant_id, p.endpoint_id, p.proposal_id, p.incident_id, p.source,
       p.evidence || jsonb_build_object('source', p.source, 'severity', p.severity),
       CASE WHEN p.status IN ('approved', 'executing', 'executed', 'simulated', 'failed') THEN 'isolate' WHEN p.status = 'denied' THEN 'deny' END,
       p.decided_by, p.decided_at,
       'recorded from the proposal: ' || p.reason || CASE WHEN p.decided_by IS NOT NULL THEN '; decided by ' || p.decided_by ELSE '' END,
       p.recovery_id,
       CASE WHEN p.status = 'executed' AND r.released_at IS NOT NULL THEN 'released'
            WHEN p.status = 'executed' THEN 'isolated'
            WHEN p.status IN ('pending', 'approved', 'executing') THEN 'pending'
            ELSE p.status END,
       CASE WHEN p.status = 'executed' THEN p.finished_at END,
       r.released_at,
       p.created_at
FROM isolation_proposals p
LEFT JOIN LATERAL (SELECT min(a.at) AS released_at FROM command_audit a
                   WHERE a.tenant_id = p.tenant_id AND a.endpoint_id = p.endpoint_id AND a.event = 'released_by_gcrf'
                     AND a.at > COALESCE(p.finished_at, p.created_at)) r ON true
ON CONFLICT (proposal_id) DO NOTHING;
