"""WI-CA-02: bounded retention for the provenance store. Run from the engine loop (maybe_run) or by hand:
   PROVENANCE_DB_PATH=... python3 ttl_job.py [days]   (default PROVENANCE_TTL_DAYS or 30)
Deletes nodes and edges older than the TTL and returns the counts, so growth is bounded and the numbers can be logged."""
import os, sys, time


def run(store, days=None, now=None):
    days = float(days if days is not None else os.environ.get("PROVENANCE_TTL_DAYS", "30"))
    if days <= 0:
        raise ValueError("TTL must be positive")
    cutoff = (now if now is not None else time.time()) - days * 86400
    n = store.conn.execute("SELECT count(*) FROM prov_nodes WHERE ts < ?", [cutoff]).fetchone()[0]
    e = store.conn.execute("SELECT count(*) FROM prov_edges WHERE ts < ?", [cutoff]).fetchone()[0]
    store.conn.execute("DELETE FROM prov_edges WHERE ts < ?", [cutoff])
    store.conn.execute("DELETE FROM prov_nodes WHERE ts < ?", [cutoff])
    return {"nodes_deleted": n, "edges_deleted": e, "cutoff": cutoff}


def maybe_run(store, every_s=3600, now=None):
    """At most once per every_s (state kept in the store's checkpoint table so a restart does not re-run it at once)."""
    now = now if now is not None else time.time()
    last = store.get_checkpoint("ttl_last_run")
    if now - last < every_s:
        return None
    r = run(store, now=now)
    store.set_checkpoint("ttl_last_run", int(now))
    return r


if __name__ == "__main__":
    import store as S
    print(run(S.ProvenanceStore(), sys.argv[1] if len(sys.argv) > 1 else None))
