# Reflection cycle (the organism looking at its own learning loop)

**What it is.** A read-only job, every 6 hours, that asks the stored facts four questions and writes metrics plus a readable report. It trains nothing, signs nothing,
approves nothing and changes no threshold, model or policy. Code: `gcrf/reflect.py`; host wrapper: `scripts/reflect.sh`.

1. How many human verdicts exist per tenant, from how many different people, and how recent?
2. Which suppression entries would the loop *draft* (`gcrf/learn_proposals.py`)? A person still reads them and two approvers still sign.
3. How many reviewed labels pass the GIE feedback rules (`model_pipeline/gie/feedback.py`: reviewer + evidence, caps, quarantine)?
4. Did earlier learning help (`gcrf/learn_measure.py`: incidents per day before and after a suppression entry)?

It also evaluates the retrain trigger from the **owner's numbers**. A number that is not set means "blocked", never a default. `build_candidate=1` is advice for a person.

## Switch on (owner)
1. Create `/etc/ghostit/reflect.env` (periods only, no secrets), e.g. `GCRF_RETRAIN_MIN_GAP_DAYS=7`, `GCRF_RETRAIN_SCHEDULE_DAYS=30`, `GCRF_RETRAIN_MIN_NEW_REVIEWED=50`.
   Optional `GCRF_REFLECT_POLICY=<path inside the gcrf container>` to measure an existing signed suppression policy.
2. Copy `scripts/systemd/ghostit-reflect.{service,timer}` to `/etc/systemd/system/`, then `systemctl daemon-reload && systemctl enable --now ghostit-reflect.timer`.
3. Read `/etc/ghostit/metrics/reflect.txt`. The exporter serves `ghostit_reflect_*` from the same folder as the other host metrics.

## Reading the report
- `BLOCKER` lines are the honest answer to "why is it not learning?" (no verdicts, one reviewer, quarantined reviewer, no owner retrain policy, incidents with no verdict).
- `ghostit_reflect_verdict_coverage_ratio` low = most incidents never get a human verdict, so the loop has little to learn from.
- `OrganismNotReflecting` = the job stopped or the host file is stale: `systemctl status ghostit-reflect.service`, `journalctl -u ghostit-reflect`.

## Not claimed
Reflection reports state; it does not prove detection quality or that learning improves outcomes. That needs measured results (see the scorecard in the project).
