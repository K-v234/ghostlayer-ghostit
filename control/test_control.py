"""Command-channel tests: signed envelopes, policy, idempotency, delivery/redelivery, execution state, audit, and the
real mTLS gRPC service (certificate identity, spoofing, revoked endpoints, foreign CAs). Real PostgreSQL:
  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=db:control/gen python -m unittest control.test_control -v   (repo root)
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import datetime
import ipaddress
import json
import os
import sys
import unittest
from unittest import mock

import grpc
import psycopg
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db"), os.path.join(ROOT, "control", "gen")):
    if p not in sys.path:
        sys.path.insert(0, p)

DSN = os.environ["GHOST_PG_DSN"]
if not psycopg.conninfo.conninfo_to_dict(DSN).get("dbname", "").endswith("_test"):
    raise SystemExit("refusing to run: these tests wipe the database, and its name must end in _test")

import control_pb2 as pb                          # noqa: E402
import control_pb2_grpc as rpc                    # noqa: E402
import ghostit_db as G                            # noqa: E402
import stores                                     # noqa: E402
from control import commands, service, signing    # noqa: E402

PRIV, PUB = signing.generate_keypair()
TRUST = {"cmd-key-1": {"ed25519": PUB}}
SIGNER = commands.Signer("cmd-key-1", PRIV)
NOW = datetime.datetime.now(datetime.timezone.utc)


# ---- test PKI -------------------------------------------------------------------------------------------
def _key():
    return ec.generate_private_key(ec.SECP256R1())


def _pem_key(k):
    return k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def make_ca(cn="Test Root CA"):
    k = _key()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    c = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(NOW - datetime.timedelta(days=1)).not_valid_after(NOW + datetime.timedelta(days=30))
         .add_extension(x509.BasicConstraints(ca=True, path_length=0), True).sign(k, hashes.SHA256()))
    return k, c


def make_leaf(ca, cn, sans, server):
    cak, cac = ca
    k = _key()
    b = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])).issuer_name(cac.subject)
         .public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(NOW - datetime.timedelta(days=1)).not_valid_after(NOW + datetime.timedelta(days=30))
         .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH if server else ExtendedKeyUsageOID.CLIENT_AUTH]), False))
    if sans:
        b = b.add_extension(x509.SubjectAlternativeName(sans), False)
    return _pem_key(k), b.sign(cak, hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


def spiffe(tenant, endpoint):
    return [x509.UniformResourceIdentifier("spiffe://ghostit.local/tenant/%s/endpoint/%s" % (tenant, endpoint))]


def sql(q, *a):
    with G.connect(DSN) as c:
        return c.execute(q, a).fetchall() if q.lstrip().upper().startswith("SELECT") else c.execute(q, a)


def setUpModule():
    os.environ["GHOST_PG_DSN"] = DSN


def tearDownModule():
    if G._pool is not None:
        G._pool.close()


def register(tenant="t1", endpoint="e1", status="active"):
    with G.connect(DSN) as c:
        stores.upsert_endpoint(c, tenant, endpoint, "host-" + endpoint, "linux", "1.0")
        if status != "active":
            stores.set_endpoint_status(c, tenant, endpoint, status)


def enq(action="ping", tenant="t1", endpoint="e1", **kw):
    with G.connect(DSN) as c:
        return commands.enqueue(c, SIGNER, tenant, endpoint, action, actor="tester", **kw)


class Base(unittest.TestCase):
    def setUp(self):
        with psycopg.connect(DSN, autocommit=True) as c:
            c.execute("DROP SCHEMA public CASCADE")
            c.execute("CREATE SCHEMA public")
        G.migrate(DSN)


# ---- envelopes --------------------------------------------------------------------------------------------
def env_fields(**kw):
    f = dict(command_id="c-1", tenant_id="t1", endpoint_id="e1", action_class="ping", parameters={"n": 1},
             created_at="2026-01-01T00:00:00Z", not_before="2026-01-01T00:00:00Z", expires_at="2026-01-01T00:15:00Z",
             policy_version=0, actor="a", idempotency_key="", verification=["ack"], signer="cmd-key-1")
    f.update(kw)
    return f


class Envelopes(unittest.TestCase):
    def test_sign_verify_and_every_tamper_is_rejected(self):
        text = signing.build(**env_fields())
        sig = signing.sign(text, PRIV)
        self.assertEqual(signing.verify(text.encode(), sig, TRUST)["command_id"], "c-1")
        self.assertIsNone(signing.verify(text.replace("ping", "isolate_network").encode(), sig, TRUST))
        self.assertIsNone(signing.verify(text.replace('"t1"', '"t2"').encode(), sig, TRUST))
        flipped = sig[:-2] + ("%02x" % (int(sig[-2:], 16) ^ 1))   # always a real change ("00" was a no-op whenever the signature already ended in 00)
        self.assertNotEqual(flipped, sig)
        self.assertIsNone(signing.verify(text.encode(), flipped, TRUST))
        other_priv, _ = signing.generate_keypair()
        self.assertIsNone(signing.verify(text.encode(), signing.sign(text, other_priv), TRUST))
        self.assertIsNone(signing.verify(text.encode(), sig, {}))
        self.assertIsNone(signing.verify(text.encode(), sig, {"cmd-key-1": {"ed25519": PUB, "ml-dsa-65": "00"}}))   # unverifiable algorithm
        for junk in (b"", b"{", b"\xff\xfe", b"[]"):
            self.assertIsNone(signing.verify(junk, sig, TRUST))

    def test_signer_named_inside_the_envelope_is_bound(self):
        text = signing.build(**env_fields(signer="cmd-key-2"))
        self.assertIsNone(signing.verify(text.encode(), signing.sign(text, PRIV), TRUST))     # unknown signer id

    def test_build_rejects_unsafe_content(self):
        for kw in ({"parameters": {"x": 1.5}}, {"parameters": {"x": "a" * 513}}, {"parameters": {"bad name": 1}},
                   {"tenant_id": "../x"}, {"policy_version": -1}, {"verification": [1]}, {"expires_at": "tomorrow"}):
            with self.assertRaises(signing.EnvelopeError, msg=str(kw)):
                signing.build(**env_fields(**kw))
        with self.assertRaises(signing.EnvelopeError):
            f = env_fields(); del f["expires_at"]; signing.build(**f)

    def test_agent_side_checks(self):
        env = json.loads(signing.build(**env_fields()))
        at = signing.parse_time("2026-01-01T00:05:00Z")
        ok = lambda **k: signing.check(env, k.get("t", "t1"), k.get("e", "e1"), k.get("now", at), k.get("seen", set()), {"ping"})
        self.assertIsNone(ok())
        self.assertEqual(ok(t="t2"), "wrong_target")
        self.assertEqual(ok(e="e2"), "wrong_target")
        self.assertEqual(ok(seen={"c-1"}), "replayed")
        self.assertEqual(ok(now=signing.parse_time("2026-01-01T00:20:00Z")), "expired")
        self.assertEqual(ok(now=signing.parse_time("2025-12-31T23:00:00Z")), "not_yet_valid")
        self.assertIsNone(ok(now=signing.parse_time("2025-12-31T23:59:30Z")))                 # inside the 60 s skew
        self.assertEqual(signing.check(env, "t1", "e1", at, set(), {"report_status"}), "unsupported_action")


# ---- enqueue ----------------------------------------------------------------------------------------------
class Enqueue(Base):
    def test_signed_envelope_is_stored_exactly_and_verifies(self):
        register()
        cid = enq("ping", parameters={"echo": "hi"}, verification=["ack"])
        row = sql("SELECT * FROM commands WHERE command_id = %s", cid)[0]
        env = signing.verify(row["envelope"].encode(), row["signature"], TRUST)
        self.assertEqual((env["command_id"], env["tenant_id"], env["endpoint_id"], env["action_class"]), (cid, "t1", "e1", "ping"))
        self.assertEqual(env["parameters"], {"echo": "hi"})
        self.assertEqual(env["actor"], "tester")
        self.assertEqual((row["kind"], row["signer"], row["status"]), ("ping", "cmd-key-1", "queued"))
        self.assertEqual([r["event"] for r in sql("SELECT event FROM command_audit WHERE command_id = %s", cid)], ["enqueued"])

    def test_default_policy_allows_read_only_actions_only_and_the_refusal_is_audited(self):
        register()
        with self.assertRaises(commands.CommandError):
            enq("restart_collector")
        self.assertEqual(sql("SELECT event FROM command_audit")[0]["event"], "refused")
        self.assertEqual(sql("SELECT count(*) AS n FROM commands")[0]["n"], 0)

    def test_tenant_policy_widens_and_its_version_is_signed(self):
        register()
        with G.connect(DSN) as c:
            v = commands.set_policy(c, "t1", ["ping", "restart_collector"], "admin")
        cid = enq("restart_collector")
        env = json.loads(sql("SELECT envelope FROM commands WHERE command_id = %s", cid)[0]["envelope"])
        self.assertEqual(env["policy_version"], v)
        with self.assertRaises(commands.CommandError):
            enq("isolate_network")                                      # not in this tenant's policy
        with self.assertRaises(commands.CommandError), G.connect(DSN) as c:
            commands.set_policy(c, "t1", ["format_disk"])

    def test_validation(self):
        register()
        for kw in ({"ttl_seconds": 5}, {"ttl_seconds": 10 ** 6}, {"not_before_seconds": 900}, {"idempotency_key": "has space"},
                   {"parameters": {"x": 1.5}}):
            with self.assertRaises((commands.CommandError, signing.EnvelopeError), msg=str(kw)):
                enq("ping", **kw)
        with self.assertRaises(commands.CommandError):
            enq("rm_rf")
        with self.assertRaises(commands.CommandError):
            enq("ping", endpoint="ghost")                               # never enrolled

    def test_endpoint_state_gates_what_may_be_sent(self):
        register("t1", "iso", "isolated")
        with G.connect(DSN) as c:
            commands.set_policy(c, "t1", ["ping", "release_isolation"])
        with self.assertRaises(commands.CommandError):
            enq("ping", endpoint="iso")
        self.assertTrue(enq("release_isolation", endpoint="iso"))
        register("t1", "gone", "revoked")
        with self.assertRaises(commands.CommandError):
            enq("ping", endpoint="gone")

    def test_idempotency_key_returns_the_same_command(self):
        register()
        a = enq("ping", idempotency_key="repair-42")
        b = enq("ping", idempotency_key="repair-42")
        self.assertEqual(a, b)
        self.assertEqual(sql("SELECT count(*) AS n FROM commands")[0]["n"], 1)
        self.assertNotEqual(a, enq("ping", idempotency_key="repair-43"))

    def test_legacy_unsigned_commands_are_never_delivered(self):
        register()
        with G.connect(DSN) as c:
            stores.enqueue_command(c, "t1", "e1", "ping")
            self.assertEqual(commands.claim(c, "t1", "e1"), [])


# ---- delivery-time re-check -------------------------------------------------------------------------------
class ClaimRecheck(Base):
    def _status(self, cid):
        return sql("SELECT status FROM commands WHERE command_id = %s", cid)[0]["status"]

    def test_policy_tightened_after_enqueue_withholds_the_command_and_audits_it(self):
        register()
        with G.connect(DSN) as c:
            commands.set_policy(c, "t1", ["ping", "restart_collector"], "admin")
        cid = enq("restart_collector")
        with G.connect(DSN) as c:
            commands.set_policy(c, "t1", ["ping"], "admin")
        with G.connect(DSN) as c:
            self.assertEqual(commands.claim(c, "t1", "e1"), [])
        self.assertEqual(self._status(cid), "cancelled")
        self.assertIn("withheld", [r["event"] for r in sql("SELECT event FROM command_audit WHERE command_id = %s", cid)])

    def test_a_command_that_is_still_allowed_is_delivered_after_an_unrelated_policy_change(self):
        register()
        cid = enq("ping")
        with G.connect(DSN) as c:
            commands.set_policy(c, "t1", ["ping", "restart_collector"], "admin")
        with G.connect(DSN) as c:
            got = commands.claim(c, "t1", "e1")
        self.assertEqual([str(r["command_id"]) for r in got], [cid])

    def test_isolating_the_endpoint_after_enqueue_keeps_only_release_isolation(self):
        register()
        with G.connect(DSN) as c:
            commands.set_policy(c, "t1", ["ping", "release_isolation"], "admin")
        ping = enq("ping")
        rel = enq("release_isolation")
        with G.connect(DSN) as c:
            c.execute("UPDATE endpoints SET status = 'isolated' WHERE tenant_id = 't1' AND endpoint_id = 'e1'")
        with G.connect(DSN) as c:
            got = commands.claim(c, "t1", "e1")
        self.assertEqual([str(r["command_id"]) for r in got], [rel])
        self.assertEqual(self._status(ping), "cancelled")


# ---- the mTLS service --------------------------------------------------------------------------------------
class Service(Base):
    @classmethod
    def setUpClass(cls):
        cls.ca = make_ca()
        cls.ca_pem = cls.ca[1].public_bytes(serialization.Encoding.PEM)
        skey, scert = make_leaf(cls.ca, "ghost-gateway", [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))], True)
        cls.server, port = service.build_server(skey, scert, cls.ca_pem, "127.0.0.1:0")
        cls.server.start()
        cls.addr = "localhost:%d" % port
        cls._channels = []

    @classmethod
    def tearDownClass(cls):
        for ch in cls._channels:
            ch.close()
        cls.server.stop(0)

    def stub(self, tenant="t1", endpoint="e1", sans="spiffe", ca=None):
        ca = ca or self.ca
        s = spiffe(tenant, endpoint) if sans == "spiffe" else [x509.DNSName("agent.local")]
        key, cert = make_leaf(ca, endpoint, s, False)
        creds = grpc.ssl_channel_credentials(root_certificates=self.ca_pem, private_key=key, certificate_chain=cert)
        ch = grpc.secure_channel(self.addr, creds)
        self._channels.append(ch)
        return rpc.ControlStub(ch)

    def checkin(self, st, **kw):
        return st.CheckIn(pb.CheckInRequest(hostname="h", platform="linux", agent_version="1.0.2", **kw), timeout=10)

    def test_checkin_registers_the_endpoint_from_the_certificate_not_the_message(self):
        st = self.stub("acme", "laptop-7")
        r = self.checkin(st, attributes={"tenant_id": "victim", "endpoint_id": "victim-host"})
        self.assertEqual((r.tenant_id, r.endpoint_id), ("acme", "laptop-7"))
        rows = sql("SELECT tenant_id, endpoint_id, hostname, cert_fingerprint FROM endpoints")
        self.assertEqual([(x["tenant_id"], x["endpoint_id"]) for x in rows], [("acme", "laptop-7")])
        self.assertEqual(len(rows[0]["cert_fingerprint"]), 64)
        self.assertEqual(sql("SELECT event FROM command_audit")[0]["event"], "checkin")

    def test_certificate_problems_are_refused(self):
        with self.assertRaises(grpc.RpcError) as e:
            self.checkin(self.stub(sans="none"))
        self.assertEqual(e.exception.code(), grpc.StatusCode.UNAUTHENTICATED)           # valid CA, but no Ghost IT identity
        other = make_ca("Other CA")
        with self.assertRaises(grpc.RpcError) as e:
            self.checkin(self.stub(ca=other))
        self.assertEqual(e.exception.code(), grpc.StatusCode.UNAVAILABLE)               # TLS handshake fails: foreign CA
        anon = grpc.secure_channel(self.addr, grpc.ssl_channel_credentials(root_certificates=self.ca_pem))
        self._channels.append(anon)
        with self.assertRaises(grpc.RpcError) as e:
            rpc.ControlStub(anon).PollCommands(pb.PollRequest(), timeout=10)
        self.assertEqual(e.exception.code(), grpc.StatusCode.UNAVAILABLE)               # no client certificate at all

    def test_poll_delivers_signed_commands_only_to_their_endpoint_then_waits_before_redelivery(self):
        st1, st2 = self.stub("t1", "e1"), self.stub("t1", "e2")
        self.checkin(st1); self.checkin(st2)
        cid = enq("ping", parameters={"echo": "x"})
        self.assertEqual(len(st2.PollCommands(pb.PollRequest(), timeout=10).commands), 0)      # someone else's command
        cmds = st1.PollCommands(pb.PollRequest(), timeout=10).commands
        self.assertEqual([c.command_id for c in cmds], [cid])
        env = signing.verify(cmds[0].envelope, cmds[0].signature.hex(), TRUST)                 # what an agent does
        self.assertEqual(env["parameters"], {"echo": "x"})
        self.assertEqual(len(st1.PollCommands(pb.PollRequest(), timeout=10).commands), 0)     # sent, not yet due again
        sql("UPDATE commands SET sent_at = now() - interval '31 seconds'")
        self.assertEqual([c.command_id for c in st1.PollCommands(pb.PollRequest(), timeout=10).commands], [cid])   # redelivered
        self.assertEqual(len([r for r in sql("SELECT event FROM command_audit WHERE command_id = %s", cid) if r["event"] == "delivered"]), 2)

    def test_not_yet_valid_expired_and_cancelled_commands_are_not_delivered(self):
        st = self.stub(); self.checkin(st)
        later = enq("ping", ttl_seconds=600, not_before_seconds=300)
        old = enq("ping")
        gone = enq("ping")
        sql("UPDATE commands SET expires_at = now() - interval '1 second' WHERE command_id = %s", old)
        with G.connect(DSN) as c:
            self.assertTrue(commands.cancel(c, "t1", "e1", gone, "ops"))
        self.assertEqual(len(st.PollCommands(pb.PollRequest(), timeout=10).commands), 0)
        sql("UPDATE commands SET not_before = now() - interval '1 second' WHERE command_id = %s", later)
        self.assertEqual([c.command_id for c in st.PollCommands(pb.PollRequest(), timeout=10).commands], [later])

    def test_report_result_lifecycle_and_idempotent_repeats(self):
        st = self.stub(); self.checkin(st)
        cid = enq("ping")
        st.PollCommands(pb.PollRequest(), timeout=10)
        done = pb.CommandResult(command_id=cid, outcome=pb.OUTCOME_SUCCEEDED, result_json='{"before":"abc","after":"def"}')
        self.assertTrue(st.ReportResult(done, timeout=10).recorded)
        self.assertTrue(st.ReportResult(done, timeout=10).recorded)                              # a retry is safe
        row = sql("SELECT status, result FROM commands WHERE command_id = %s", cid)[0]
        self.assertEqual((row["status"], row["result"]), ("done", {"before": "abc", "after": "def"}))
        with self.assertRaises(grpc.RpcError) as e:                                              # cannot rewrite history
            st.ReportResult(pb.CommandResult(command_id=cid, outcome=pb.OUTCOME_FAILED), timeout=10)
        self.assertEqual(e.exception.code(), grpc.StatusCode.FAILED_PRECONDITION)
        self.assertEqual(sql("SELECT status FROM commands WHERE command_id = %s", cid)[0]["status"], "done")
        events = [r["event"] for r in sql("SELECT event FROM command_audit WHERE command_id = %s ORDER BY audit_id", cid)]
        self.assertEqual(events, ["enqueued", "delivered", "succeeded", "refused"])

    def test_an_agent_can_report_that_it_rejected_a_command(self):
        st = self.stub(); self.checkin(st)
        cid = enq("ping")
        st.PollCommands(pb.PollRequest(), timeout=10)
        st.ReportResult(pb.CommandResult(command_id=cid, outcome=pb.OUTCOME_REJECTED, result_json='{"reason":"expired"}'), timeout=10)
        self.assertEqual(sql("SELECT status FROM commands WHERE command_id = %s", cid)[0]["status"], "rejected")

    def test_cannot_report_for_another_endpoints_command_or_an_unknown_id(self):
        st1, st2 = self.stub("t1", "e1"), self.stub("t1", "e2")
        self.checkin(st1); self.checkin(st2)
        cid = enq("ping")
        st1.PollCommands(pb.PollRequest(), timeout=10)
        for bad in (cid, "00000000-0000-0000-0000-000000000000", "not-a-uuid"):
            with self.assertRaises(grpc.RpcError) as e:
                st2.ReportResult(pb.CommandResult(command_id=bad, outcome=pb.OUTCOME_SUCCEEDED), timeout=10)
            self.assertEqual(e.exception.code(), grpc.StatusCode.FAILED_PRECONDITION)
        self.assertEqual(sql("SELECT status FROM commands WHERE command_id = %s", cid)[0]["status"], "sent")
        with self.assertRaises(grpc.RpcError) as e:
            st1.ReportResult(pb.CommandResult(command_id=cid), timeout=10)                     # outcome missing
        self.assertEqual(e.exception.code(), grpc.StatusCode.INVALID_ARGUMENT)

    def test_oversized_result_is_truncated_not_stored(self):
        st = self.stub(); self.checkin(st)
        cid = enq("ping")
        st.PollCommands(pb.PollRequest(), timeout=10)
        st.ReportResult(pb.CommandResult(command_id=cid, outcome=pb.OUTCOME_SUCCEEDED, result_json='{"x":"' + "a" * 30000 + '"}'), timeout=10)
        self.assertEqual(sql("SELECT result FROM commands WHERE command_id = %s", cid)[0]["result"], {"truncated": True})

    def test_revoked_endpoint_is_refused_and_the_refusal_is_audited(self):
        st = self.stub(); self.checkin(st)
        register("t1", "e1", "revoked")
        for call in (lambda: self.checkin(st), lambda: st.PollCommands(pb.PollRequest(), timeout=10)):
            with self.assertRaises(grpc.RpcError) as e:
                call()
            self.assertEqual(e.exception.code(), grpc.StatusCode.PERMISSION_DENIED)
        self.assertGreaterEqual(len([r for r in sql("SELECT event FROM command_audit") if r["event"] == "refused"]), 2)

    def test_database_failure_is_reported_as_unavailable_never_as_success(self):
        st = self.stub()
        with mock.patch.object(service.ghostit_db, "connect", side_effect=RuntimeError("db down")):
            with self.assertRaises(grpc.RpcError) as e:
                self.checkin(st)
        self.assertEqual(e.exception.code(), grpc.StatusCode.UNAVAILABLE)

    def test_expire_marks_overdue_commands_and_audits_them(self):
        st = self.stub(); self.checkin(st)
        cid = enq("ping")
        sql("UPDATE commands SET expires_at = now() - interval '1 second'")
        with G.connect(DSN) as c:
            self.assertEqual(commands.expire(c), 1)
        self.assertEqual(sql("SELECT status FROM commands WHERE command_id = %s", cid)[0]["status"], "expired")
        self.assertEqual(sql("SELECT event FROM command_audit WHERE command_id = %s ORDER BY audit_id DESC LIMIT 1", cid)[0]["event"], "expired")


if __name__ == "__main__":
    unittest.main()
