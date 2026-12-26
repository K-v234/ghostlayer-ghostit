# Feature data contract (GIE-01)

Schema id `ghost.behaviour.v1`: the 17 names of `detection/behavioral/features.py` in that order (pinned by `names_sha256`). The v1 feature list is locked; semantic changes need a new schema id (GIE-02), read side by side.

## Versioned record (`record_schema_version` 1)
`ts`, `v` (17 floats), `obs` (17 bools), `feature_schema_id`, `names_sha256`, `sample_kind` (observed | simulated | synthetic | replayed | unknown), optional `tenant_id`, `machine_id`, `boot_id`, `entity`, `platform`, `collector_version`, `quality` (flag list). `ts` and `v` are the legacy field names so older readers still work.

## Accepted shapes
| Shape | Origin | Handling |
|---|---|---|
| `gie_v1` | new logger | exact: version, schema id, names hash, mask, kind all checked |
| `fv_log_v1` `{ts, v}` | old logger | order = schema v1; `sample_kind` unknown; unavailable features unobserved |
| `named_v1` `{name: value, ...}` | old trainer file | all 17 names and nothing else, or rejected |

## Rejected (counted by reason)
not_an_object, unknown_shape, vector_not_a_list, wrong_length, not_a_number (null, bool, string), non_finite (NaN, Infinity), out_of_range (>1e12), no_timestamp, unexpected_fields, named_record_missing_features, unknown_record_version, unknown_feature_schema, feature_order_mismatch, bad_observed_mask, unavailable_feature_marked_observed, unknown_sample_kind, bad_quality_flags, malformed_json. Exact duplicates are dropped once.

## Missing is not zero
A feature that is absent, non-finite, or unavailable by contract (`active_hours_deviation`, `session_duration_z`) has `obs` false. The training matrix still has 17 columns (the model input is fixed), so unobserved cells are zero-filled on purpose; the trainer lists the columns with no observed value in `training_metadata.json` (`load_report.unobserved_columns`). A real measured 0.0 stays an observed zero.

## Trust
`data_source` is `real` only when every record is `observed`. Legacy lines are `unknown`; the signing guard refuses to sign a model trained on anything but `real`.
