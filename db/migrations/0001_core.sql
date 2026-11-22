-- Ghost IT core relational schema.
-- Blueprint split: PostgreSQL holds incidents, endpoints, policies and commands.
-- Events and analytics live in ClickHouse, never here.

CREATE TABLE incidents (
    incident_id    text PRIMARY KEY,
    tenant_id      text NOT NULL DEFAULT 'default',
    created_at     timestamptz NOT NULL,
    updated_at     timestamptz NOT NULL,
    host           text NOT NULL DEFAULT '',
    severity       text NOT NULL,
    confidence     double precision NOT NULL,
    window_type    text NOT NULL,
    tactic_id      text NOT NULL,
    tactic_name    text NOT NULL,
    technique_id   text NOT NULL,
    technique_name text NOT NULL,
    alert_count    integer NOT NULL DEFAULT 0,
    alert_ids      jsonb NOT NULL DEFAULT '[]',
    sources        jsonb NOT NULL DEFAULT '[]',
    summary        text NOT NULL DEFAULT '',
    closed         boolean NOT NULL DEFAULT false
);
CREATE INDEX incidents_open_idx    ON incidents (updated_at DESC) WHERE NOT closed;
CREATE INDEX incidents_host_idx    ON incidents (host, created_at DESC);
CREATE INDEX incidents_created_idx ON incidents (created_at DESC);
CREATE INDEX incidents_tenant_idx  ON incidents (tenant_id, created_at DESC);

CREATE TABLE alerts (
    alert_id    text PRIMARY KEY,
    incident_id text,
    tenant_id   text NOT NULL DEFAULT 'default',
    source      text NOT NULL,
    severity    text NOT NULL,
    ts          timestamptz NOT NULL,
    pid         integer NOT NULL DEFAULT 0,
    host        text NOT NULL DEFAULT '',
    comm        text NOT NULL DEFAULT '',
    reason      text NOT NULL DEFAULT '',
    event_type  text NOT NULL DEFAULT '',
    raw_json    jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX alerts_incident_idx ON alerts (incident_id);
CREATE INDEX alerts_ts_idx       ON alerts (ts DESC);

-- One row per enrolled agent. Identity (tenant_id, endpoint_id) is the client-certificate
-- identity the gateway already verifies.
CREATE TABLE endpoints (
    tenant_id        text NOT NULL,
    endpoint_id      text NOT NULL,
    hostname         text NOT NULL DEFAULT '',
    platform         text NOT NULL DEFAULT '',
    agent_version    text NOT NULL DEFAULT '',
    cert_fingerprint text,
    status           text NOT NULL DEFAULT 'active'
                     CHECK (status IN ('active', 'isolated', 'revoked', 'retired')),
    first_seen       timestamptz NOT NULL DEFAULT now(),
    last_seen        timestamptz NOT NULL DEFAULT now(),
    attributes       jsonb NOT NULL DEFAULT '{}',
    PRIMARY KEY (tenant_id, endpoint_id)
);
CREATE INDEX endpoints_last_seen_idx ON endpoints (last_seen DESC);

-- Versioned policies: every publish is a new immutable version, exactly one is active.
CREATE TABLE policies (
    policy_id  uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id  text NOT NULL,
    name       text NOT NULL,
    version    integer NOT NULL,
    body       jsonb NOT NULL,
    active     boolean NOT NULL DEFAULT false,
    created_by text NOT NULL DEFAULT '',
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name, version)
);
CREATE UNIQUE INDEX policies_one_active_idx ON policies (tenant_id, name) WHERE active;

-- Commands to agents (self-healing actions, isolate, collect, ...). Lifecycle:
-- queued -> sent -> done | failed, or expired / cancelled.
CREATE TABLE commands (
    command_id   uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id    text NOT NULL,
    endpoint_id  text NOT NULL,
    kind         text NOT NULL,
    payload      jsonb NOT NULL DEFAULT '{}',
    status       text NOT NULL DEFAULT 'queued'
                 CHECK (status IN ('queued', 'sent', 'done', 'failed', 'expired', 'cancelled')),
    requested_by text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT clock_timestamp(),   -- not now(): keeps FIFO order inside one transaction
    expires_at   timestamptz NOT NULL,
    sent_at      timestamptz,
    completed_at timestamptz,
    result       jsonb,
    FOREIGN KEY (tenant_id, endpoint_id) REFERENCES endpoints (tenant_id, endpoint_id)
);
CREATE INDEX commands_pending_idx ON commands (tenant_id, endpoint_id, created_at)
    WHERE status IN ('queued', 'sent');
