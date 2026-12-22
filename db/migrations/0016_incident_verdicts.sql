-- A named person's judgement on an incident (true_positive / false_positive / unknown), whether or not it ever became an isolation case.
-- Most incidents are never isolated, so response_outcomes.verdict alone leaves the learning loop with almost no labels.
-- The detection rules behind the incident are copied in at the time of the verdict (alerts and incidents can be pruned later; the label must stay).
-- One current verdict per incident; every change is also written to command_audit (event 'incident_verdict').
CREATE TABLE incident_verdicts (
    incident_id  text PRIMARY KEY,
    tenant_id    text NOT NULL,
    host         text NOT NULL DEFAULT '',
    severity     text NOT NULL DEFAULT '',
    technique_id text NOT NULL DEFAULT '',
    rules        jsonb NOT NULL DEFAULT '[]',
    verdict      text NOT NULL CHECK (verdict IN ('true_positive', 'false_positive', 'unknown')),
    verdict_by   text NOT NULL CHECK (verdict_by <> ''),
    verdict_at   timestamptz NOT NULL DEFAULT now(),
    verdict_note text NOT NULL DEFAULT ''
);
CREATE INDEX incident_verdicts_tenant_idx ON incident_verdicts (tenant_id, verdict_at DESC);
