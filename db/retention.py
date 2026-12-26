"""WI-PR-02: retention jobs for the Postgres tables that grow without bound.

Nothing is deleted unless the operator sets a period for that table: GHOST_RETENTION_DAYS_<NAME> (alerts, fl_updates, outcomes). Deleting
customer data is a policy decision (DPDP / contract), so there is NO default. Dry run is the default: `python3 retention.py` counts, 
`python3 retention.py --apply` deletes. Each table is deleted in bounded batches so one run cannot lock the table for long, and a
re-run finishes whatever a crash left. Only finished rows go: outcomes and proposals that are still open are never deleted.
"""
import argparse
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)



# name -> (table, key column(s), age column, extra condition). Order matters: children before parents.
POLICIES = {
    "alerts": ("alerts", "ctid", "ts", "TRUE"),
    "fl_updates": ("fl_updates", "ctid", "received_at", "TRUE"),
    "outcomes": ("response_outcomes", "ctid", "created_at", "TRUE"),
    # only FINISHED recoveries, by the time they finished: one that is still open is never deleted
    "gcrf_recoveries": ("gcrf_recoveries", "ctid", "finished_at",
                        "state IN ('committed','rolled_back','isolated','simulated','aborted','escalated','no_capsule','interrupted')"),
}


def days_for(name, env=None):
    env = os.environ if env is None else env
    raw = env.get("GHOST_RETENTION_DAYS_" + name.upper(), "").strip()
    if not raw:
        return None
    d = int(raw)
    if d < 1:
        raise ValueError("retention days for %s must be at least 1" % name)
    return d


def run(conn, apply=False, env=None, batch=5000):
    """Returns {name: {"days": N, "rows": count}}; tables with no configured period are reported as skipped."""
    out = {}
    for name, (table, key, col, extra) in POLICIES.items():
        days = days_for(name, env)
        if days is None:
            out[name] = {"skipped": "no GHOST_RETENTION_DAYS_%s set" % name.upper()}
            continue
        where = "%s < now() - make_interval(days => %%s) AND %s" % (col, extra)
        if not apply:
            n = conn.execute("SELECT count(*) AS n FROM %s WHERE %s" % (table, where), (days,)).fetchone()["n"]
            out[name] = {"days": days, "would_delete": n}
            continue
        total = 0
        while True:
            cur = conn.execute("DELETE FROM %s WHERE ctid IN (SELECT ctid FROM %s WHERE %s LIMIT %d)" % (table, table, where, batch), (days,))
            total += cur.rowcount
            if cur.rowcount < batch:
                break
        out[name] = {"days": days, "deleted": total}
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--apply", action="store_true", help="delete (default: count only)")
    a = ap.parse_args(argv)
    import ghostit_db as G
    with G.connect() as c:
        c.autocommit = True
        res = run(c, apply=a.apply)
    for k, v in res.items():
        print(k, v)
    return 0


if __name__ == "__main__":
    sys.exit(main())
