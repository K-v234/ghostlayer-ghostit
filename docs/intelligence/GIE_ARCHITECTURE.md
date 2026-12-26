# GIE architecture (what exists, what is wired)

Flow: agent events -> `features_v2.WindowV2` (16 features + observed mask + quality) -> `FeatureRecord` (versioned, schema-pinned) -> dataset (`model_pipeline/gie/dataset.py`, labels with provenance, manifest hashes) -> split by scenario run (`splits.py`) -> benchmark (`bench.py`) -> candidate in the registry (`lifecycle.py`) -> shadow (`shadow.py`) -> gate -> signed human approval -> activate -> rollback.

| Part | Status |
|---|---|
| Live scoring (17-feature schema `ghost.behaviour.v1`) | unchanged, Live |
| Logger writes versioned records (`GHOST_FV_LOG`) | Live in code after merge; deploy needed |
| v2 features, datasets, bench, lifecycle, shadow, feedback | Built-not-wired / Tested |
| GCRF | untouched; only execution authority. Nothing in `model_pipeline/gie/` imports it (test enforces) |

Authority rule: a model produces a score. It cannot send a command, change a threshold or activate itself. Activation needs a signed approval by an approver listed in `approvers.json`, on a candidate whose shadow gate passed.

## Federated readiness (GIE-09, documentation only)
Collective learning stays disabled. Before any activation the following must exist and be tested: per-tenant opt-in with legal review, no raw events leaving a tenant, signed update envelopes, update clipping and norm bounds, poisoning screens (same quarantine ideas as `feedback.py`), a server that cannot see tenant identity, and the lifecycle gate applied to the aggregated model like any candidate. None of this is built.
