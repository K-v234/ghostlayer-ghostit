"""Endpoint self-healing tests: real PostgreSQL, the real command store and signing, a fake agent that verifies
signatures and answers like the Rust agent, and a fake telemetry source. Run (repo root):
  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=db python -m unittest gcrf.test_endpoint -v
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import http.server
import json
import os
import sys
import threading
import time
import unittest

import psycopg

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db")):
    if p not in sys.path:
        sys.path.insert(0, p)

DSN = os.environ["GHOST_PG_DSN"]
if not psycopg.conninfo.conninfo_to_dict(DSN).get("dbname", "").endswith("_test"):
    raise SystemExit("refusing to run: these tests wipe the database, and its name must end in _test")

import ghostit_db as G                                       # noqa: E402
import stores                                                # noqa: E402
from control import commands, signing                        # noqa: E402
from gcrf import capsule as C                                # noqa: E402
from gcrf import store                                       # noqa: E402
from gcrf.endpoint import EndpointAdapter                    # noqa: E402
from gcrf.engine import Engine                               # noqa: E402
from gcrf.executor import ActionFailed, ChannelError, CommandChannel  # noqa: E402
from gcrf.telemetry import ClickHouseTelemetry, TelemetryError        # noqa: E402

T, E = "tenant-1", "laptop-7"
RES = "endpoint:%s/%s" % (T, E)
CPRIV, CPUB = C.generate_keypair()
CTRUST = {"test-signer": {"ed25519": CPUB}}
KPRIV, KPUB = signing.generate_keypair()
SIGNER = commands.Signer("cmd-1", KPRIV)
AGENT_TRUST = {"cmd-1": {"ed25519": KPUB}}
CAPSULE = json.load(open(os.path.join(ROOT, "gcrf", "capsules", "endpoint_collector_silent.json")))
CAPSULE["signer"] = "test-signer"


def setUpModule():
    os.environ["GHOST_PG_DSN"] = DSN
    # WI-GC-06: an endpoint with no operator-set criticality needs a human, so these tests declare theirs
    import json, tempfile
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w") as fh:
        json.dump({r: {"owner": "test-owner", "criticality_score": 30, "blast_radius": 1, "dependencies_known": True}
                   for r in (RES, "endpoint:tenant-2/desk-9")}, fh)
    os.environ["GCRF_CRITICALITY_FILE"] = path


def tearDownModule():
    if G._pool is not None:
        G._pool.close()


class FakeTelemetry:
    def __init__(self):
        self.last = int(time.time()) - 1000
        self.fail = False

    def last_received(self, tenant, endpoint):
        if self.fail:
            from gcrf.telemetry import TelemetryError as TE
            raise TE("down")
        return self.last


class FakeAgent(threading.Thread):
    """Polls the real command store, verifies the signature like the Rust agent, answers like it."""
    def __init__(self, telemetry, collector_up=False, stalled=False, restart_works=True):
        super().__init__(daemon=True)
        self.tel, self.up, self.stalled, self.restart_works = telemetry, collector_up, stalled, restart_works
        self.generation, self.seen, self.stop = 1, [], False

    def result(self, env):
        a, prm = env["action_class"], env["parameters"]
        if a == "ping":
            return "succeeded", {"pong": prm.get("echo", "")}
        if a == "probe_collector":
            return "succeeded", {"collector_up": self.up, "attached": 49 if self.up else 0, "generation": self.generation,
                                 "probe_event_seen": self.up and not self.stalled}
        if a == "report_status":
            return "succeeded", {"collector": {"up": self.up, "attached": 49 if self.up else 0, "generation": self.generation}}
        if a == "restart_collector":
            self.generation += 1
            if self.restart_works:
                self.up, self.stalled = True, False
                self.tel.last = int(time.time())
            return "succeeded", {"restarted": True, "generation": self.generation}
        return "rejected", {"reason": "unsupported_action"}

    def run(self):
        while not self.stop:
            with G.connect() as c:
                rows = commands.claim(c, T, E)
            for r in rows:
                env = signing.verify(r["envelope"].encode() if isinstance(r["envelope"], str) else r["envelope"], r["signature"], AGENT_TRUST)
                if env is None:
                    outcome, res = "rejected", {"reason": "bad_signature"}
                else:
                    self.seen.append(env["action_class"])
                    outcome, res = self.result(env)
                with G.connect() as c:
                    commands.complete(c, T, E, r["command_id"], outcome, json.dumps(res))
            time.sleep(0.05)


class Base(unittest.TestCase):
    allow = ("restart_collector",)

    def setUp(self):
        with psycopg.connect(DSN, autocommit=True) as c:
            c.execute("DROP SCHEMA public CASCADE")
            c.execute("CREATE SCHEMA public")
        G.migrate(DSN)
        with G.connect() as c:
            stores.upsert_endpoint(c, T, E, "h", "linux", "1.0")
            if self.allow:
                commands.set_policy(c, T, list(commands.DEFAULT_ALLOWED) + list(self.allow), "test")
        store.publish_capsule(CAPSULE, C.sign(CAPSULE, CPRIV), C.digest(CAPSULE))
        self.tel = FakeTelemetry()
        self.channel = CommandChannel(SIGNER, poll_s=0.05)
        self.agents = []

    def tearDown(self):
        for a in self.agents:
            a.stop = True
        for a in self.agents:
            a.join(timeout=5)       # a thread still inside a DB call would deadlock the next setUp's DROP SCHEMA

    def agent(self, **kw):
        a = FakeAgent(self.tel, **kw)
        a.start()
        self.agents.append(a)
        return a

    def adapter(self, **kw):
        kw.setdefault("sustain", 1)
        kw.setdefault("wait_s", 4)
        kw.setdefault("fresh_wait_s", 3)
        return EndpointAdapter(T, E, self.channel, self.tel, silence_s=120, **kw)

    def engine(self, simulate=False):
        return Engine(trust=CTRUST, simulate=simulate, holder="t1")

    def cmd_rows(self):
        with G.connect() as c:
            return c.execute("SELECT kind, status FROM commands ORDER BY created_at").fetchall()


class Healing(Base):
    def test_detached_collector_is_restarted_and_proven_with_independent_evidence(self):
        ag = self.agent(collector_up=False)
        res = self.engine().run(T, RES, self.adapter())
        self.assertEqual(res.outcome, "committed", res.reason)
        self.assertEqual(ag.seen.count("restart_collector"), 1)
        self.assertTrue(ag.up)
        stages = {x["name"]: x for x in store_stages(res.recovery_id)}
        self.assertTrue(stages["independent_proof"]["ok"])
        sources = {w["source"] for w in stages["independent_proof"]["detail"]["witnesses"]}
        self.assertEqual(sources, {"endpoint_self", "control_plane", "functional"})
        kinds = [r["kind"] for r in self.cmd_rows()]
        self.assertEqual(sorted(set(kinds)), ["ping", "probe_collector", "report_status", "restart_collector"])
        self.assertTrue(all(r["status"] == "done" for r in self.cmd_rows()))

    def test_an_endpoint_not_in_the_operator_catalog_is_not_repaired_on_its_own(self):
        """WI-GC-06: unknown dependencies mean a human decides; the agent is never sent a restart."""
        ag = self.agent(collector_up=False)
        keep = os.environ["GCRF_CRITICALITY_FILE"]
        os.environ["GCRF_CRITICALITY_FILE"] = "/nonexistent/catalog.json"
        try:
            res = self.engine().run(T, RES, self.adapter())
        finally:
            os.environ["GCRF_CRITICALITY_FILE"] = keep
        self.assertEqual(res.outcome, "awaiting_approval", res.reason)
        self.assertNotIn("restart_collector", ag.seen)

    def test_stalled_collector_is_also_restarted(self):
        ag = self.agent(collector_up=True, stalled=True)
        self.assertEqual(self.engine().run(T, RES, self.adapter()).outcome, "committed")
        self.assertEqual(ag.generation, 2)

    def test_healthy_collector_but_silent_telemetry_is_not_restarted(self):
        ag = self.agent(collector_up=True, stalled=False)       # the fault is downstream of the agent
        res = self.engine().run(T, RES, self.adapter())
        self.assertNotEqual(res.outcome, "committed")
        self.assertNotIn("restart_collector", ag.seen)
        self.assertIn("probe_collector", ag.seen)

    def test_unreachable_agent_is_never_restarted_and_the_probe_is_cancelled(self):
        res = self.engine().run(T, RES, self.adapter(wait_s=1))      # no agent running
        self.assertNotEqual(res.outcome, "committed")
        self.assertEqual([r["status"] for r in self.cmd_rows()], ["cancelled"])


class PolicyOff(Base):
    allow = ()

    def test_default_policy_allows_the_probe_but_never_the_restart(self):
        ag = self.agent(collector_up=False)
        res = self.engine().run(T, RES, self.adapter())
        self.assertNotEqual(res.outcome, "committed")
        self.assertEqual(ag.seen, ["probe_collector"])
        with G.connect() as c:
            self.assertEqual(c.execute("SELECT count(*) AS n FROM command_audit WHERE event = 'refused'").fetchone()["n"], 0)


class Failure(Base):
    def test_a_restart_that_brings_no_telemetry_back_is_not_committed(self):
        ag = self.agent(collector_up=False, restart_works=False)
        res = self.engine().run(T, RES, self.adapter())
        self.assertEqual(res.outcome, "rolled_back")
        with G.connect() as c:
            self.assertEqual(c.execute("SELECT status FROM endpoints WHERE endpoint_id = %s", (E,)).fetchone()["status"], "active")
        # failure counts: an immediate second attempt is denied by the cooldown, not run again
        again = self.engine().run(T, RES, self.adapter())
        self.assertNotEqual(again.outcome, "committed")
        self.assertEqual(ag.seen.count("restart_collector"), 1)

    def test_simulation_probes_but_changes_nothing(self):
        ag = self.agent(collector_up=False)
        res = self.engine(simulate=True).run(T, RES, self.adapter())
        self.assertEqual(res.outcome, "simulated")
        self.assertNotIn("restart_collector", ag.seen)
        self.assertFalse(ag.up)

    def test_without_a_command_key_gcrf_cannot_act(self):
        ad = EndpointAdapter(T, E, None, self.tel, silence_s=120, sustain=1)
        self.assertEqual(ad.supported_actions(), set())


class Observe(Base):
    def test_silence_must_be_sustained_and_a_never_seen_endpoint_is_not_silent(self):
        ad = self.adapter(sustain=2)
        self.assertFalse(ad.observe(RES)["diverged"])           # first silent reading
        self.assertTrue(ad.observe(RES)["diverged"])            # second
        self.tel.last = int(time.time())
        self.assertFalse(ad.observe(RES)["diverged"])           # recovered: counter resets
        self.tel.last = 0
        for _ in range(3):
            self.assertFalse(ad.observe(RES)["diverged"])       # never sent anything

    def test_telemetry_store_down_is_not_a_divergence(self):
        self.tel.fail = True
        o = self.adapter().observe(RES)
        self.assertFalse(o["diverged"])
        self.assertIn("probe_error", o)

    def test_an_isolated_endpoint_is_left_alone(self):
        with G.connect() as c:
            stores.set_endpoint_status(c, T, E, "isolated")
        self.assertFalse(self.adapter().observe(RES)["diverged"])


class Channel(Base):
    def test_policy_refusal_and_timeout_and_failed_result(self):
        with self.assertRaises(ChannelError):
            self.channel.send(T, E, "isolate_network", {}, wait_s=1)          # not allowed by policy
        with self.assertRaises(ChannelError):
            self.channel.send(T, E, "ping", {}, wait_s=0.3)                   # nobody answers: cancelled
        self.assertEqual(self.cmd_rows()[-1]["status"], "cancelled")

    def test_same_idempotency_key_is_one_command(self):
        self.agent()
        a = self.channel.send(T, E, "ping", {"echo": "x"}, key="k1", wait_s=3)
        b = self.channel.send(T, E, "ping", {"echo": "x"}, key="k1", wait_s=3)
        self.assertEqual((a, b), ({"pong": "x"}, {"pong": "x"}))
        self.assertEqual(len(self.cmd_rows()), 1)


def store_stages(rid):
    with G.connect() as c:
        return c.execute("SELECT stages FROM gcrf_recoveries WHERE recovery_id = %s", (rid,)).fetchone()["stages"]


class ClickHouseProbe(unittest.TestCase):
    def serve(self, body, status=200):
        seen = {}

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(s):
                seen["path"], seen["headers"] = s.path, {k.lower(): v for k, v in s.headers.items()}
                seen["sql"] = s.rfile.read(int(s.headers["Content-Length"])).decode()
                s.send_response(status); s.end_headers(); s.wfile.write(body.encode())

            def log_message(*a):
                pass
        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        return "http://127.0.0.1:%d/" % srv.server_port, seen

    def test_query_uses_server_side_parameters_and_credentials_headers(self):
        url, seen = self.serve("1700000123\n")
        ch = ClickHouseTelemetry(url, "u", "pw", "ghostit")
        self.assertEqual(ch.last_received("t'; DROP TABLE x;--", "e1"), 1700000123)
        self.assertNotIn("DROP", seen["sql"])
        self.assertIn("param_t=", seen["path"]); self.assertIn("param_e=e1", seen["path"])
        self.assertEqual((seen["headers"]["x-clickhouse-user"], seen["headers"]["x-clickhouse-key"]), ("u", "pw"))

    def test_errors_and_garbage_raise_telemetry_error(self):
        url, _ = self.serve("boom", 500)
        with self.assertRaises(TelemetryError):
            ClickHouseTelemetry(url, "u", "p", "d").last_received("t", "e")
        url, _ = self.serve("not-a-number")
        with self.assertRaises(TelemetryError):
            ClickHouseTelemetry(url, "u", "p", "d").last_received("t", "e")
        with self.assertRaises(TelemetryError):
            ClickHouseTelemetry("http://127.0.0.1:1/", "u", "p", "d", timeout=1).last_received("t", "e")



class Compromise(Base):
    def test_silent_collector_with_recent_canary_hit_is_never_restarted(self):
        self.tel.canary_hits = lambda tenant, since_s: 3
        ag = self.agent(collector_up=False)
        res = self.engine().run(T, RES, self.adapter())
        self.assertNotEqual(res.outcome, "committed")
        self.assertNotIn("restart_collector", ag.seen)

    def test_without_canary_hits_the_restart_still_happens(self):
        self.tel.canary_hits = lambda tenant, since_s: 0
        ag = self.agent(collector_up=False)
        self.assertEqual(self.engine().run(T, RES, self.adapter()).outcome, "committed")
        self.assertEqual(ag.seen.count("restart_collector"), 1)

if __name__ == "__main__":
    unittest.main()
