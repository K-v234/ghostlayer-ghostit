-- Checkpointed detector state: one row per component (ransomware EMA baselines, attack chains,
-- pid->comm cache, T1110 failure windows). Written atomically by the detection engine, read at start-up.

CREATE TABLE detector_state (
    name     text PRIMARY KEY,
    version  integer NOT NULL,
    payload  jsonb NOT NULL,
    saved_at timestamptz NOT NULL DEFAULT now()
);
