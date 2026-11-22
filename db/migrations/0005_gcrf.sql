-- Ghost Causal Recovery Fabric (GCRF): signed recovery capsules, repair leases with fencing tokens,
-- the recovery transaction log / recovery memory, and per-capsule circuit breakers.

CREATE TABLE gcrf_capsules (
    capsule_id      text NOT NULL,
    version         text NOT NULL,
    manifest        jsonb NOT NULL,
    signatures      jsonb NOT NULL,                 -- {"ed25519": "<hex>"}; more algorithms can be added later
    manifest_sha256 text NOT NULL,
    signer          text NOT NULL,
    published_at    timestamptz NOT NULL DEFAULT now(),
    revoked         boolean NOT NULL DEFAULT false,
    revoked_reason  text,
    PRIMARY KEY (capsule_id, version)
);

CREATE SEQUENCE gcrf_fencing_seq;                   -- monotonically increasing fencing tokens

CREATE TABLE gcrf_leases (
    resource      text PRIMARY KEY,
    holder        text NOT NULL,
    fencing_token bigint NOT NULL,
    acquired_at   timestamptz NOT NULL DEFAULT now(),
    expires_at    timestamptz NOT NULL
);

CREATE TABLE gcrf_recoveries (
    recovery_id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id        text NOT NULL,
    resource         text NOT NULL,
    capsule_id       text,
    capsule_version  text,
    state            text NOT NULL CHECK (state IN
        ('started', 'awaiting_approval', 'approved', 'running',                       -- not finished
         'committed', 'rolled_back', 'isolated', 'simulated', 'aborted', 'escalated',
         'no_capsule', 'interrupted')),                                               -- finished
    fingerprint      jsonb NOT NULL DEFAULT '{}',   -- causal state fingerprint: observation + diagnosis + impact
    attempt          integer NOT NULL DEFAULT 1,
    fencing_token    bigint,
    stages           jsonb NOT NULL DEFAULT '[]',   -- one entry per stage: name, ok, time, detail (witness results included)
    simulated        boolean NOT NULL DEFAULT false,
    cleared          boolean NOT NULL DEFAULT false, -- an operator reset the failure streak
    approved_by      text,
    reason           text NOT NULL DEFAULT '',
    started_at       timestamptz NOT NULL DEFAULT now(),
    finished_at      timestamptz,
    time_to_recovery_s double precision
);
CREATE INDEX gcrf_recoveries_resource_idx ON gcrf_recoveries (resource, started_at DESC);
CREATE INDEX gcrf_recoveries_open_idx ON gcrf_recoveries (state) WHERE state IN ('started', 'awaiting_approval', 'approved', 'running');

CREATE TABLE gcrf_breakers (
    capsule_id text PRIMARY KEY,
    state      text NOT NULL DEFAULT 'closed' CHECK (state IN ('closed', 'open')),
    failures   integer NOT NULL DEFAULT 0,
    opened_at  timestamptz
);
