# GIE baseline (GIE-00)

Repository `K-v234/ghostlayer-ghostit`, main at `00567e545ffa62e041568eb3ea753b9faf9525bc` (26 Dec 2026). The plan was written against `4406c363`; main has moved a long way since (production-readiness PRs #124 to #171), so each finding below was re-checked on this SHA. Nothing in this phase changes live scoring.

## Learning paths that exist today
| Path | Code | What it does | State |
|---|---|---|---|
| In-process Isolation Forest | `detection/behavioral/isolation_forest.py` `add_sample` / `train` | Collects non-alerted windows (cap 5000), refits at milestones 100/250/500/1000/2500/5000, saves a pickle with an integrity check | Live (scoring default: sklearn) |
| Window log | same file, `_log_vector` (opt-in `GHOST_FV_LOG`) | Appends one JSON line per window, rotated at `GHOST_FV_LOG_MAX_MB` | Live only under `docker-compose.onnx-shadow.yml` and `scripts/detection_worker.sh` |
| Offline trainer | `model_pipeline/train.py` | Reads `feature_vectors.jsonl`, trains, exports ONNX, signs; refuses non-real data (`signing_guard.py`) | Built, run by hand and by the CI throwaway-key workflow |
| Controlled learning loop | `model_pipeline/learn.py` | build candidate from the window log, test on held-out, probes, incumbent, ONNX; shadow; promote (signs, release machine only); rollback re-signs previous model with a higher version | Built, operator-run |
| ONNX runtime | `inference/runtime.py`, `signing.py`, `hybrid_signing.py` | Verifies signature, anti-rollback version, loads the model | Live when `GHOST_ONNX_SCORING=1`; shadow when `GHOST_ONNX_SHADOW=1` |
| File registry | `model_pipeline/registry.py` | Register / mark verified / `rollback()` selects the previous entry; does NOT reload a running model | Built, not the operational path |
| Federated learning | `fl_*` tables, `db/` FL code | Lab privacy budget | Tested only; collective learning stays off |

Active in each configuration: default = in-process sklearn forest scores; `onnx-shadow` overlay = sklearn scores, ONNX logged only; `GHOST_ONNX_SCORING=1` = signed ONNX scores with sklearn fallback. No path lets a model send a command: execution belongs to GCRF.

## Findings re-checked on this SHA
| ID | Finding | Status on main |
|---|---|---|
| GIE-001 | Logger writes `{"ts","v":[17]}`, `train.load_training_data` read named keys with `.get(name, 0.0)` | **REPRODUCED** (`model_pipeline/test_gie001_repro.py` failed with all-zero rows counted as real). **FIXED in this PR** (strict importer) |
| GIE-002 | `network_bytes_out` = connects x 1500; `file_entropy_delta` = extension ratio; two features constant 0.0 | Still true. Already documented in `FEATURE_CONTRACT` (WI-DE-01). Not fixed: GIE-02 |
| GIE-003 | Event names in the extractor vs real agents | Partly audited in WI-DE-01 (auth, privilege, mmap have no Windows source). Full mapping: GIE-02 |
| GIE-004 | Several learning paths | True (table above). One lifecycle: GIE-05 |
| GIE-005 | Not alerted is not verified benign | True; the engine already keeps flagged windows out of the buffer |
| GIE-006 | Registry rollback only selects | True. `learn.py` rollback does re-sign; registry does not reload |
| GIE-007 | CI model workflow uses a throwaway key | True, unchanged |
| GIE-008 | Causal graph unvalidated end to end | Improved by WI-CA-01..03 (scoped ids, provenance), still no trained graph model |
| GIE-009 | FL privacy budget is a lab value | True |

Another zero-fill found: `GhostIsolationForest.add_sample` builds its in-memory vector with `.get(f, 0.0)` and the logger did the same. The logger now writes an observed mask (below). The in-memory buffer still zero-fills; it never leaves the process and the engine always supplies all 17 keys, so this is left for GIE-02.

## Data flow (as built)
agent event -> pipeline -> detection engine (`run_once`) -> behavioural extractor (`features.py`, 15 s window) -> per-entity EWMA and population baselines + Isolation Forest -> alert (rule `C2_*`) ; below-threshold windows -> forest buffer and, if `GHOST_FV_LOG` is set, the window log -> `learn.py` / `train.py` -> candidate -> (human) sign -> signed ONNX -> runtime reload. Feedback: `incident_verdicts` and `response_outcomes` tables exist (WI learning loop) but are not yet connected to a training set.

## What changed in GIE-01
- `detection/behavioral/feature_record.py`: schema `ghost.behaviour.v1`, strict importer for three shapes, observed mask, source label, duplicate detection.
- `isolation_forest._log_vector` writes the versioned fields next to the legacy `ts`/`v` (older readers keep working) and an `obs` mask; a missing feature is written as NOT observed.
- `train.load_training_data` uses the importer; `data_source` is `real` only when every record says `observed`. Legacy lines say `unknown`, which the signing guard refuses.
- The importer ships inside `detection/` so it is in the detection image (an import from `model_pipeline/` would have failed silently there, because the logger never raises).

## Test commands
```
python3 model_pipeline/test_gie001_repro.py
python3 detection/behavioral/test_feature_record.py
PYTHONPATH=.:pipeline:detection GHOST_INTERNAL_SECRET=x python3 detection/behavioral/test_fv_log.py
python3 model_pipeline/test_learn.py ; python3 model_pipeline/test_signing_guard.py
```
