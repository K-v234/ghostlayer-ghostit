import os, sys, time
import ghostit_db as G
import stores
from gcrf import isolation_desk as D
from gcrf.endpoint import EndpointAdapter
from gcrf.executor import CommandChannel
from gcrf.probe import TcpProbe
T, E = "customer-test-001", "vm-test"
RES = "endpoint:%s/%s" % (T, E)
mode = sys.argv[1]
if mode == "migrate":
    files = sorted(p.stem for p in G.MIGRATIONS_DIR.glob("*.sql"))
    with G.connect() as c:
        done = {r["version"] for r in c.execute("SELECT version FROM schema_migrations")}
    pending = [f for f in files if f not in done]
    print("pending migrations:", pending)
    if pending == ["0014_isolation_proposals"]:
        print("applied now:", G.migrate())
    elif not pending:
        print("already applied")
    else:
        print("ABORT-MIG")
elif mode == "incident":
    iid = sys.argv[2]
    with G.connect() as c:
        host = c.execute("SELECT hostname FROM endpoints WHERE tenant_id=%s AND endpoint_id=%s", (T, E)).fetchone()["hostname"]
        now = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
        stores.upsert_incident(c, {"incident_id": iid, "tenant_id": T, "created_at": now, "updated_at": now, "host": host, "severity": "critical",
            "confidence": 0.95, "window_type": "rapid", "tactic_id": "TA0040", "tactic_name": "Impact", "technique_id": "T1486",
            "technique_name": "Data Encrypted for Impact", "alert_count": 3, "alert_ids": [], "sources": ["live-test"],
            "summary": "LIVE TEST of the isolation desk, not a real incident", "closed": False})
    print("incident inserted for host", host)
elif mode == "cycle":
    ch = CommandChannel.from_env()
    probe = TcpProbe({"%s/%s" % (T, E): sys.argv[2]}, timeout_s=3)
    ad = EndpointAdapter(T, E, ch, None, prober=probe, wait_s=40)
    os.environ["GCRF_ISOLATION_SECONDS"] = "150"
    n = D.cycle({RES: (T, ad)}, simulate=False)
    print("cycle handled", n, "approved proposal(s)")
    p = D.listing(1)[0]
    print("PROPOSAL", p["proposal_id"], p["status"], "incident=%s" % p["incident_id"], "requested_by=%s" % p["requested_by"], "decided_by=%s" % p["decided_by"], "recovery=%s" % p["recovery_id"])
    with G.connect() as c:
        print("endpoint status:", c.execute("SELECT status FROM endpoints WHERE tenant_id=%s AND endpoint_id=%s", (T, E)).fetchone()["status"])
    print("external probe blocked now:", probe.blocked(T, E))
elif mode == "records":
    with G.connect() as c:
        p = c.execute("SELECT * FROM isolation_proposals ORDER BY created_at DESC LIMIT 1").fetchone()
        r = c.execute("SELECT state, stages FROM gcrf_recoveries WHERE recovery_id = %s", (p["recovery_id"],)).fetchone() if p["recovery_id"] else None
    print("proposal:", p["status"], "approved_by=%s" % p["decided_by"], "note=%s" % p["decision_note"], "recovery_linked=%s" % bool(r))
    if r:
        print("recovery state:", r["state"], "| first stage:", r["stages"][0]["name"], r["stages"][0]["detail"].get("approved_by"))
elif mode == "close":
    with G.connect() as c:
        c.execute("UPDATE incidents SET closed = true, updated_at = now() WHERE incident_id = %s", (sys.argv[2],))
    print("test incident closed")
