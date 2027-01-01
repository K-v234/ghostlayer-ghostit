# Ghost IT validation programme (PROPOSED)

Status: DRAFT. Only authorised, isolated lab machines. No live malware. No customer data. No unapproved attack simulation. No credential bypass.

## Independence
One physical machine running both Linux and Windows is not independent. Required for claims: two independent Linux hosts with at least 3 days of benign data each (B6), two additional Windows machines (B5), and an unseen-variant author who did not tune on dev (B9).

## Data discipline
Windows: baseline (8 h), dev (4 h) and a single untouched test capture. Research code refuses any capture declaring a test-split scenario. No tuning on the test capture. Existing captures and caches are never modified or deleted (`~/ghostlab_*`).

## Tools to evaluate (lab only, with approval)
MITRE Caldera and Atomic Red Team for scripted techniques; current ATT&CK detection strategies as the mapping reference. Each technique run needs a written scope, machine list, rollback and owner approval first.

## Measures reported
Per platform and per rule: detection recall on the attack set, false incidents per endpoint-day against the provisional budgets, review-queue load, time to detect where timestamps allow. Both `http` and `topic` evidence modes reported. Baselines always included.

## Blockers (owner-dependent)
B1 second reviewer; B2 about 30 human verdicts; B3 off-host backup target; B4 release signing key off platform VM; B5 extra Windows machines; B6 extra Linux hosts; B7 alert-budget approval; B8 Windows agent and 4688 timing after the test capture; B9 unseen-variant author; B10 Linux persistence scenario.

## Exit verdict
PASS, FAIL or BLOCKED per criterion in `GHOST_IT_DETECTION_ACCEPTANCE_CRITERIA.md`. Shadow GO/NO-GO defaults to NO-GO if any criterion is UNKNOWN. No wording such as "production-ready" or "fully intelligent" is used.
