# Verdicts: how the system gets its labels

The learning loop (`gcrf/learn_proposals.py`) can only learn from a named person's judgement. Two places record it:

| Where | What it labels | How |
|---|---|---|
| Incident story (dashboard, "Was this a real attack?") | any incident, isolated or not | buttons Real attack / False alarm / Not sure; `POST /api/incidents/{id}/verdict` |
| Response screen (isolation cases) | an isolation case | existing buttons; `POST /api/isolation/outcomes/{id}/verdict` |
| CLI | either | `python -m gcrf.cli incident-verdict TENANT INCIDENT_ID WHO true_positive\|false_positive\|unknown [NOTE]`, `isolation-verdict OUTCOME_ID WHO ...` |

- The verdict is stored with the person's login name (the server takes it from the session; it is never typed by the caller) and the detection rules behind the incident at that moment (`incident_verdicts`, migration 0016). Changing a verdict replaces it and writes the earlier one to `command_audit` (event `incident_verdict`).
- Only an incident behind exactly **one** detection rule labels that rule. An incident from several rules is kept as a label for the incident but names no rule, because which rule was wrong is not known.
- An incident that was isolated and judged in both places counts once (through the isolation case).

## See what the loop would draft (read-only)
```
cd ~/ghostlayer-ghostit
docker exec ghostit-gcrf python -m gcrf.cli learn-report
```
It prints the number of labelled cases and the DRAFT suppression entries. It changes nothing and signs nothing. A draft needs at least 3 false-positive verdicts from 2 different people within 60 days and no real attack ever recorded for that tenant and rule; a rule family that must never be suppressed is never drafted (see `docs/runbooks/suppression-policy.md`).

## Rule of thumb for the people giving verdicts
Judge **real attack** only when you know it was malicious. "My own shell" or "our own admin script" is a false alarm. If you are not sure, choose Not sure: it is not counted either way.

Migration 0016 (`incident_verdicts`) is applied by `python db/ghostit_db.py migrate` (needs `GHOST_PG_DSN`); services that already call `migrate()` at start (for example the alert engine) also apply it on their next restart. It only adds a table.

## Did the learning help? (read-only)
```
docker exec ghostit-gcrf python -m gcrf.cli learn-measure --policy /path/to/suppression-policy.json --days 14
```
Prints how many incidents of the last 14 days have a human verdict and, for each suppression entry, incidents per day before and after it began, plus any real attack judged on that rule afterwards. It says "too early" for entries younger than 7 days and flags REVIEW if a real attack was judged on a suppressed rule. A lower number can also mean a quieter week: read it with the days shown. Without verdicts there is nothing to show, and the report says so.
(Needs the verdict branch's table `incident_verdicts`; apply migration 0016 first.)
