# Fault-injection drills (WI-DR-04)

**Never against the live stack.** The harness `scripts/drills/fault_drill.py` only accepts a compose project named `drill-*` and needs `--i-know-this-is-a-disposable-stack` to act. Without it, `plan` prints what would happen and nothing is touched.

```
python3 scripts/drills/fault_drill.py list
python3 scripts/drills/fault_drill.py plan broker-down --project drill-1
python3 scripts/drills/fault_drill.py run  broker-down --project drill-1 --i-know-this-is-a-disposable-stack
```
It injects, waits, then ALWAYS restores (even if the inject failed) and writes `artifacts/acceptance/WI-DR-04/<scenario>.json`. The harness does not judge pass or fail: a person checks the `expect` line for each scenario and records the result in the evidence file.

| Scenario | Kind | What must be true afterwards |
|---|---|---|
| broker-down | scripted | gateway keeps accepting; no event lost after restore; `ghostit_detection_event_errors_total` stays 0 |
| postgres-down | scripted | dashboard-api errors rather than shows stale data; GCRF refuses actions; no half-written incident |
| clickhouse-down | scripted | storage lane retries; backlog drains; no duplicates |
| objstore-down | scripted | archive writer spools; ledger gap reported |
| disk-full | manual | throwaway volume only; clear error; recovers when space is freed |
| cert-expiry | manual | short-lived drill cert; renew or fail closed (`certificates.md`) |
| clock-skew | manual | drill gateway only; stale/future rejected |
| key-loss | manual | DRILL signing key only; commands refuse; restore from drill backup |

Status: harness and unit tests exist; **no scenario has been run** because there is no disposable stack. Owner action: create one (`docker compose -p drill-1 ...` with the production compose list from `deploy/profiles.yml` once captured, separate volumes, no real tenants).
