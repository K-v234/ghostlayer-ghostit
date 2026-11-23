-- Federated collective intelligence (blueprint C10): registered participants, signed model versions, training rounds,
-- the signed client updates the aggregator accepted, and an append-only event trail.

CREATE TABLE fl_clients (
    client_id    text PRIMARY KEY,
    tenant_id    text NOT NULL,
    public_key   text NOT NULL,                       -- hex Ed25519; updates must verify against it
    status       text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked')),
    registered_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE fl_models (
    model_version  integer PRIMARY KEY,
    params         bytea NOT NULL,                    -- float64 little endian
    params_sha256  text NOT NULL,
    parent_sha256  text,
    norm_mean      bytea NOT NULL,                    -- normalisation shared by every participant (from the signed reference)
    norm_std       bytea NOT NULL,
    reference_version text NOT NULL,
    reference_root text NOT NULL,
    statement      text NOT NULL,                     -- exact signed text
    signature      text NOT NULL,
    signer         text NOT NULL,
    round_id       integer,
    created_at     timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE fl_rounds (
    round_id     serial PRIMARY KEY,
    base_version integer NOT NULL REFERENCES fl_models (model_version),
    base_sha256  text NOT NULL,
    state        text NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'closed', 'failed')),
    spec         jsonb NOT NULL,                      -- epochs, lr, batch, clip_norm, epsilon, delta, min_clients
    opened_at    timestamptz NOT NULL DEFAULT now(),
    closed_at    timestamptz,
    result       jsonb,
    reason       text NOT NULL DEFAULT ''
);

CREATE TABLE fl_updates (
    round_id    integer NOT NULL REFERENCES fl_rounds (round_id),
    client_id   text NOT NULL REFERENCES fl_clients (client_id),
    envelope    text NOT NULL,                        -- exact signed text
    signature   text NOT NULL,
    n_samples   integer NOT NULL,
    trust       double precision,                     -- FLTrust score once the round is closed
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (round_id, client_id)                 -- one update per client per round: replays and duplicates cannot count twice
);

CREATE TABLE fl_events (
    event_id  bigserial PRIMARY KEY,
    at        timestamptz NOT NULL DEFAULT clock_timestamp(),
    event     text NOT NULL,                          -- model_created | round_opened | update_accepted | update_refused | round_closed | round_failed | client_registered
    round_id  integer,
    client_id text,
    detail    jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX fl_events_round_idx ON fl_events (round_id, at);

-- privacy ledger: what each model release cost (basic composition: epsilons add up). A round that would exceed the
-- model's total budget does not run.
CREATE TABLE fl_privacy (
    round_id      integer PRIMARY KEY REFERENCES fl_rounds (round_id),
    mode          text NOT NULL,                       -- central | none
    epsilon       double precision NOT NULL,
    delta         double precision NOT NULL,
    cohort        integer NOT NULL,
    sensitivity   double precision NOT NULL,
    noise_sigma   double precision NOT NULL,
    cumulative_epsilon double precision NOT NULL,
    at            timestamptz NOT NULL DEFAULT now()
);
