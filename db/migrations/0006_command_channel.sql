-- Command channel (blueprint section 05 C): signed, expiring, idempotent commands with durable execution
-- state and an independent audit trail. The signed envelope is stored as the exact text that was signed,
-- so verification never depends on JSON re-serialisation.

ALTER TABLE commands
    ADD COLUMN not_before      timestamptz,
    ADD COLUMN policy_version  integer,
    ADD COLUMN idempotency_key text,
    ADD COLUMN envelope        text,           -- the exact signed bytes (UTF-8 JSON)
    ADD COLUMN signature       text,           -- hex Ed25519 over envelope
    ADD COLUMN signer          text;

-- an agent can refuse a command (expired, replayed, unsigned, out of policy, unsupported): that is a state of its own
ALTER TABLE commands DROP CONSTRAINT commands_status_check;
ALTER TABLE commands ADD CONSTRAINT commands_status_check
    CHECK (status IN ('queued', 'sent', 'done', 'failed', 'rejected', 'expired', 'cancelled'));

-- one idempotency key per endpoint: repeating a request returns the same command instead of a second one
CREATE UNIQUE INDEX commands_idempotency_idx ON commands (tenant_id, endpoint_id, idempotency_key)
    WHERE idempotency_key IS NOT NULL;

-- append-only audit trail of everything that happens to a command
CREATE TABLE command_audit (
    audit_id    bigserial PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT clock_timestamp(),
    command_id  uuid,
    tenant_id   text NOT NULL,
    endpoint_id text NOT NULL,
    event       text NOT NULL,                 -- enqueued | delivered | succeeded | failed | rejected | cancelled | expired | refused | checkin
    actor       text NOT NULL DEFAULT '',
    detail      jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX command_audit_command_idx ON command_audit (command_id, at);
CREATE INDEX command_audit_endpoint_idx ON command_audit (tenant_id, endpoint_id, at DESC);
