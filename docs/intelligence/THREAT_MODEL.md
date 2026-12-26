# GIE threat model

| Threat | Control | Status |
|---|---|---|
| Label poisoning by one analyst or a flood of verdicts | reviewer quarantine, per-host cap, dedup, evidence required | Tested (synthetic cases) |
| Model output treated as ground truth | `model_predicted` provenance refused | Tested |
| Synthetic data presented as real | `sample_kind`, `claims_allowed=false`, signing guard | Tested |
| Cross-tenant leakage | tenant id required, other tenants dropped, record tenant mismatch skipped | Tested |
| Tampered or swapped model | hash + signature + approval + version floor | Tested |
| Rollback to a known-vulnerable model | anti-rollback floor; rollback re-signs higher | Tested |
| Shadow candidate acting | shadow imports no action code (test); returns only the active score | Tested |
| Missing candidate output read as "benign" | recorded unavailable, never 0 | Tested |
| Malformed or hostile training file | strict importer, 18 rejection codes, bounded values | Tested |
| Evasion (living off the land, slow-and-low) | not measured; needs a real labelled dataset | BLOCKED |
| Model theft / model inversion | not assessed | Not done |
