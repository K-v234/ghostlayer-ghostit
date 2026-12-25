# Phase 0 baseline (25 Dec 2026)

Baseline commit: `4406c363c2e354c2320f40f09baf8a5b9a8598c9` (main). Checked against `origin/main` before work started: identical, main had not moved. Working tree clean. This document is evidence level **integration-tested at CI level plus local unit runs**. It is not a statement of product readiness.

## Test matrix (what was run for this baseline)

| Component | Command | Environment | Level | Result |
|---|---|---|---|---|
| Linux agent | `cd agent/rust && cargo test --release` | sandbox, no kernel | unit | 84 passed, 0 failed |
| Agent sender | `cd agent/sender && cargo test --release` | sandbox | unit | 31 passed, 0 failed |
| Windows sidecar | `cd agent/winsidecar && cargo test --release` | sandbox (Linux build) | unit | 26 passed, 0 failed |
| Control agent | `cd agent/control && cargo test --release` | sandbox (Linux build) | unit | 91 passed, 0 failed |
| Gateway | `cd gateway && cargo test --release` | sandbox | unit | 39 passed, 0 failed |
| Dashboard | `cd dashboard/command && npx vitest run` | sandbox | unit | 12 files, 67 tests passed |
| Python suite (182 test files) | `scripts/ci_python_tests.sh` | needs PostgreSQL `*_test` | integration | NOT run locally (refuses without a `_test` DSN); CI on main is green |
| CI on main | GitHub Actions `CI` | GitHub runners | integration | success at the baseline SHA |
| Security workflow | `.github/workflows/security.yml` | GitHub runners | advisory | scanners run with `continue-on-error`; the `container-scan` job fails on every branch (Trivy download) and is ignored today. A failed scan is therefore not reported as a failure: see WI-SEC-01 |
| Visual comparison | `npm run test:visual` (in CI) | GitHub runners | advisory | `continue-on-error: true`; mismatches are reported but do not fail the build |
| Windows collector | not built in this baseline | needs mingw cross build | none here | CI job exists (WIN-01); live runs only on lab PC |
| eBPF object | not loaded here | needs kernel + root | none here | verified live on the lab VM earlier |

Not run here and why: PostgreSQL-backed Python tests (no database in the sandbox), eBPF loading (no kernel privileges), Windows runtime (no Windows host), any live drill (forbidden by the plan: lab VM untouched).

Repository size (tracked files 996): Rust about 12,500 lines, Python about 55,800, C/C++/headers about 7,800, TypeScript/TSX about 2,900, shell about 4,700, SQL 677, compose YAML about 3,800. Tests: 182 Python test files, 232 Rust `#[test]`, 12 dashboard test files.

## Verified facts that drive the backlog (each read in the code at the baseline SHA)

- `gcrf/adapters.py`: `ConsumerLagAdapter.supported_actions()` advertises actions, and `run_action` raises `ActionNotExecutable("no executor is registered ...")`. Placeholder actions are advertised. (BL-05)
- `causal-engine/autonomous_response.py`: execution is retired and refuses. But `pipeline/server_v2.py` (the sidestores container) still imports `AutonomousResponseEngine` and reads its decision history, so the retired path still takes part in decision-side effects. (BL-06)
- `detection/behavioral/features.py`: `auth_failure_rate` is hard-coded `0.0` with the comment "Requires auth log integration" even though the agent now sends `auth_failure` events; `network_bytes_out` is labelled estimated. (Phase 2 item 9, Phase 6)
- `model_pipeline/train.py`: documented to fall back to synthetic data and to export to ONNX and sign. `model_pipeline/learn.py` is the gated path. Two lifecycles coexist. (BL-08)
- `detection/engine.py` is 1,611 lines; detector calls are crash-sandboxed, the rest of the loop is not (`docs/TECHNICAL_DEBT.md`). (Phase 3)
- Compose: 95 files; the base `docker-compose.yml` defines 5 services; 19 services (gateway, redpanda, postgres, clickhouse, control, gcrf, lanes...) exist only in overlays; `detection` is changed by 35 files. See `OVERLAY_INVENTORY.md`. (BL-03)
- Ports: control `9444` binds `${GHOST_CTL_BIND:-0.0.0.0}` by default; canary `8080` and honeypot `2222` publish on all interfaces (by design for deception, still to be confirmed per profile); dashboard API binds `127.0.0.1:8001` over plain HTTP. (BL-10)
- Windows replay duplicates and missing exits: from the 25 Dec lab test (461 rows for 400 launches; 397 of 400 exits). Evidence level: lab-verified, one PC. (BL-01, BL-02)
- AG-01 loss report: lab-verified on the Linux VM only; the Windows counters stay in `collector.log`. (BL-02)

## Plan items this baseline could not confirm from the repo

BL-13 (mesh positive path): the 25 Dec lab test only exercised rejections; confirmed as stated. BL-14 (economics): no metering code found. BL-11 PII heuristic: path-based flag in the archive writers, as stated in the capability file. Nothing in the plan was found to be wrong; two details were sharpened above (sidestores still imports the retired engine; `features.py` auth rate).

## Reproduce

    git checkout 4406c363c2e354c2320f40f09baf8a5b9a8598c9
    for d in agent/rust agent/sender agent/winsidecar agent/control gateway; do (cd $d && cargo test --release); done
    (cd dashboard/command && npm ci && npx vitest run)
    python3 scripts/production_readiness/gen_overlay_inventory.py > /tmp/inv.md   # compare with OVERLAY_INVENTORY.md

Python suite: start a PostgreSQL, set `GHOST_PG_DSN=postgresql://.../ghostit_test`, run `scripts/ci_python_tests.sh` (the script refuses any database whose name does not end in `_test`).
