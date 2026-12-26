# Housekeeping: erasure retry and data retention (WI-PR-02)

Off by default. Nothing is deleted until the owner chooses periods.

1. Decide the periods with the DPO/counsel (contract and DPDP). The tables: alerts, fl_updates, response_outcomes (labels used by learning; keep long), gcrf_recoveries (finished ones only).
2. Create `/etc/ghostit/housekeeping.env` (root, mode 644, periods only, no secrets):
   `GHOST_RETENTION_DAYS_ALERTS=365`, `GHOST_RETENTION_DAYS_FL_UPDATES=180`, `GHOST_RETENTION_DAYS_OUTCOMES=730`, `GHOST_RETENTION_DAYS_GCRF_RECOVERIES=365`.
   Start with `GHOST_HOUSEKEEPING_DRY_RUN=1` on a line of its own: the run then only counts.
3. Look at one dry run: `sudo /opt/ghostit/scripts/housekeeping.sh` and read the counts. Remove the DRY_RUN line when they look right.
4. Install: copy `scripts/systemd/ghostit-housekeeping.{service,timer}` to `/etc/systemd/system/` and `scripts/housekeeping.sh` to `/opt/ghostit/scripts/`; `systemctl daemon-reload`; `systemctl enable --now ghostit-housekeeping.timer`.
5. The same run retries erasures that ended `failed` or that started and never finished (30 minutes old). It never runs an erasure that is waiting for its second approver.

Not covered here: object-store versions (`scripts/objstore_retention.sh`, its own timer), Redpanda topics (broker setting, see below), ClickHouse events (erased per customer by the erasure API; no age-based deletion is configured), the causal graph (ttl_job, 30 days).

## Topic retention (broker setting, not verified)
Topic retention is configured on the broker, not in this repository. After deploy, read the real values and record them in `docs/production_readiness/data_catalog.yml`:
`docker exec <redpanda-container> rpk topic describe ghost.events.v2 -c | grep -i retention` (repeat for each topic in the catalog).
Topics cannot be erased per tenant: the catalog says so, and a customer's events stay there until the topic's own retention ends.
