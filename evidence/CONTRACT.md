# Evidence contract (Phase 4a)

Status: BUILT and TESTED offline (12 tests). Not deployed; nothing live imports `evidence/`; `causal-engine/graph.py` is neither changed nor replaced. No detection claim.

## Why
`causal-engine/graph.py` (its own header says 40%: "graph structure done, GNN integration pending") links processes and files from pid and path and stores only a timestamp and free attributes on each edge: there is no observed/inferred label. Pids are reused, the Windows native record has no process start time (telemetry/CONTRACT.md), and paths can be truncated, so a link built from pid alone is a guess that the graph presents like a fact.

## What it adds
- `Relation` OBSERVED / INFERRED / UNKNOWN on every edge, each with a written basis; an OBSERVED edge must name the canonical records it rests on.
- `parent_edge` (process start): OBSERVED only with pid, ppid and both start times; INFERRED with ids but no start times (always the case on Windows today); UNKNOWN without ids (a missing id is never treated as pid 0).
- `file_edge`: OBSERVED only with pid, process start time and a full, untruncated path.
- `Confidence` must say what the number means. `Finding` needs an originating rule or model, supporting edges, and explicit contradicting and missing-telemetry lists (empty is allowed, absent is not); `summary()` reports observed, inferred and unknown counts and `all_observed`.

## Not done
Network, credential and injection edges; a timeline builder; adapters from the existing graph or stored incidents; any change to `graph.py`, `explainability_engine.py` or the incident store. Those need a reviewed integration plan and, for stored data, the M4.4-F sidecar.

## Rollback
Delete `evidence/` and restore the `"evidence"` exclusion line in `telemetry/test_registry.py`.
