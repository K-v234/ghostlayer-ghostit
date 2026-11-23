"""Federation transport over real mTLS gRPC and real PostgreSQL: certificate identity bound to the signing key, refusals and their codes,
a full round over the wire, the sidecar's own checks, and the scheduler (open, close early, window expiry, interval, failed rounds).
  GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=db python -m unittest fl.test_service -v      (repo root)
WARNING: wipes schema 'public' of that database, which must be named *_test."""
import datetime
import ipaddress
import json
import os
import sys
import unittest

import grpc
import numpy as np
import psycopg
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "db"), os.path.join(ROOT, "fl", "gen")):
    if p not in sys.path:
        sys.path.insert(0, p)

DSN = os.environ["GHOST_PG_DSN"]
if not psycopg.conninfo.conninfo_to_dict(DSN).get("dbname", "").endswith("_test"):
    raise SystemExit("refusing to run: these tests wipe the database, and its name must end in _test")

import federation_pb2 as pb                              # noqa: E402
import federation_pb2_grpc as rpc                        # noqa: E402
import ghostit_db as G                                   # noqa: E402
from fl import dp, merkle, model, protocol, service, synth   # noqa: E402
from fl.client import Client, ClientError                # noqa: E402
from fl.server import Server                             # noqa: E402
from fl.sidecar import Sidecar                           # noqa: E402

NOW = datetime.datetime.now(datetime.timezone.utc)
D, H = 16, 4
SPEC = model.Spec(D, H)
A = synth.world(D, 3, 0)
REF_PRIV, REF_PUB = merkle.generate_keypair()
MODEL_PRIV, MODEL_PUB = merkle.generate_keypair()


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


def spiffe(tenant, endpoint="fl-sidecar"):
    return [x509.UniformResourceIdentifier("spiffe://ghostit.local/tenant/%s/endpoint/%s" % (tenant, endpoint))]


def q(sql, *a):
    with G.connect(DSN) as c:
        r = c.execute(sql, a)
        return r.fetchall() if r.description else None


def make_ref(shift=0.6):
    r = np.random.default_rng(1)
    Ar = A + shift * np.random.default_rng(2).normal(size=A.shape)
    X = np.vstack([synth.benign(Ar, 200, r), synth.malicious(A, 40, r)])
    return merkle.ReferenceDataset(X, [0] * 200 + [1] * 40, ["redteam"] * 80 + ["synthetic"] * 80 + ["darpa_tc"] * 80, "2026Q4")


class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        os.environ["GHOST_PG_DSN"] = DSN
        cls.ca = make_ca()
        cls.ca_pem = cls.ca[1].public_bytes(serialization.Encoding.PEM)
        skey, scert = make_leaf(cls.ca, "ghost-gateway", [x509.DNSName("localhost"), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))], True)
        with psycopg.connect(DSN, autocommit=True) as c:
            c.execute("DROP SCHEMA public CASCADE")
            c.execute("CREATE SCHEMA public")
        G.migrate(DSN)
        ref = make_ref()
        cls.fed = Server(SPEC, ref, ref.sign(REF_PRIV), REF_PUB, MODEL_PRIV, rng=np.random.default_rng(5))
        cls.server, port = service.build_server(service.Servicer(cls.fed), skey, scert, cls.ca_pem, "127.0.0.1:0")
        cls.server.start()
        cls.addr = "localhost:%d" % port
        cls._closers = []

    @classmethod
    def tearDownClass(cls):
        for c in cls._closers:
            c()
        cls.server.stop(0)
        if G._pool is not None:
            G._pool.close()

    def setUp(self):
        for t in ("fl_events", "fl_privacy", "fl_updates", "fl_rounds", "fl_models", "fl_clients"):
            q("DELETE FROM " + t) if t != "fl_models" else None
        q("DELETE FROM fl_models")
        self.fed.init_model()
        self.rng = np.random.default_rng(7)
        self.keys, self.data = {}, {}
        for i in range(8):
            self.enroll("c%d" % i, "tenant-c%d" % i)

    def enroll(self, client, tenant):
        priv, pub = merkle.generate_keypair()
        self.keys[client] = (priv, pub)
        self.fed.register_client(client, tenant, pub)
        self.data[client] = synth.benign(A, 200, self.rng)

    def channel(self, tenant, ca=None, sans="spiffe"):
        s = spiffe(tenant) if sans == "spiffe" else [x509.DNSName("agent.local")]
        key, cert = make_leaf(ca or self.ca, "fl-sidecar", s, False)
        return key, cert

    def sidecar(self, client, tenant=None, trusted_model_pub=MODEL_PUB, signer_client=None):
        """A sidecar whose certificate is for `tenant` (default: the client's own) and that signs as `signer_client` (default: itself)."""
        tenant = tenant or "tenant-" + client
        who = signer_client or client
        key, cert = self.channel(tenant)
        cl = Client(who, self.keys[who][0], SPEC, trusted_model_pub, dp.Budget(100.0), np.random.default_rng(abs(hash(client)) % 1000))
        sc = Sidecar(self.addr, key, cert, self.ca_pem, cl, lambda: self.data[client])
        self._closers.append(sc.close)
        return sc

    def raw_stub(self, tenant="tenant-c0", ca=None, sans="spiffe"):
        key, cert = self.channel(tenant, ca, sans)
        ch = grpc.secure_channel(self.addr, grpc.ssl_channel_credentials(root_certificates=self.ca_pem, private_key=key, certificate_chain=cert))
        self._closers.append(ch.close)
        return rpc.FederationStub(ch)

    def open(self, **kw):
        kw.setdefault("min_clients", 3); kw.setdefault("lr", 0.1); kw.setdefault("privacy", "none")
        return self.fed.open_round(**kw)

    def auroc(self):
        m = self.fed.latest_model()
        r = np.random.default_rng(11)
        tb, tm = synth.benign(A, 300, r), synth.malicious(A, 300, r)
        n = lambda X: (X - m["norm_mean"]) / m["norm_std"]
        return model.auroc(model.scores(SPEC, m["params"], n(tb)), model.scores(SPEC, m["params"], n(tm)))


class Wire(Base):
    def test_a_full_round_over_mtls_produces_a_better_signed_model(self):
        before = self.auroc()
        rid = self.open()
        for i in range(8):
            self.assertEqual(self.sidecar("c%d" % i).step(), "accepted")
        res = self.fed.close_round(rid)
        self.assertEqual((res["state"], res["new_version"]), ("closed", 2))
        self.assertGreater(self.auroc(), before + 0.05)
        self.assertEqual(q("SELECT count(*) AS n FROM fl_updates WHERE round_id = %s", rid)[0]["n"], 8)

    def test_no_open_round_means_idle_and_a_second_poll_after_submitting_is_idle(self):
        sc = self.sidecar("c0")
        self.assertEqual(sc.step(), "idle")
        self.open()
        self.assertEqual(sc.step(), "accepted")
        self.assertEqual(sc.step(), "idle")                              # cannot be made to submit twice
        self.assertEqual(self.sidecar("c0").step(), "idle")              # a restarted sidecar learns from the server that it is done
        self.assertEqual(q("SELECT count(*) AS n FROM fl_updates")[0]["n"], 1)

    def test_the_certificate_tenant_is_bound_to_the_signing_key(self):
        rid = self.open()
        # certificate says tenant-c1, but the update is signed as c2 (a valid, enrolled key of ANOTHER tenant)
        out = self.sidecar("c1", signer_client="c2").step()
        self.assertEqual(out, "refused: this signing key does not belong to your tenant")
        self.assertEqual(q("SELECT count(*) AS n FROM fl_updates WHERE round_id = %s", rid)[0]["n"], 0)
        ev = q("SELECT detail FROM fl_events WHERE event = 'identity_mismatch'")
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["detail"], {"certificate_tenant": "tenant-c1", "key_tenant": "tenant-c2"})

    def test_a_tenant_that_is_not_enrolled_cannot_even_fetch_the_round(self):
        self.open()
        key, cert = self.channel("stranger")
        st = self.raw_stub("stranger")
        with self.assertRaises(grpc.RpcError) as cm:
            st.GetRound(pb.RoundRequest(), timeout=10)
        self.assertEqual(cm.exception.code(), grpc.StatusCode.PERMISSION_DENIED)
        self.assertIn("not enrolled", cm.exception.details())

    def test_connections_without_a_valid_identity_are_rejected(self):
        self.open()
        other_ca = make_ca("Other CA")
        with self.assertRaises(grpc.RpcError) as cm:                     # certificate from a CA the service does not trust
            self.raw_stub("tenant-c0", ca=other_ca).GetRound(pb.RoundRequest(), timeout=10)
        self.assertEqual(cm.exception.code(), grpc.StatusCode.UNAVAILABLE)
        with self.assertRaises(grpc.RpcError) as cm:                     # trusted CA but no Ghost IT identity in the SAN
            self.raw_stub(sans="dns").GetRound(pb.RoundRequest(), timeout=10)
        self.assertEqual(cm.exception.code(), grpc.StatusCode.UNAUTHENTICATED)

    def test_a_revoked_client_is_refused_and_the_reason_is_recorded(self):
        rid = self.open()
        self.fed.revoke_client("c3")
        self.assertEqual(self.sidecar("c3").step(), "refused: tenant is not enrolled in federation")     # its tenant has no active client left
        self.assertEqual(q("SELECT count(*) AS n FROM fl_updates WHERE round_id = %s", rid)[0]["n"], 0)

    def test_refusal_codes_and_reasons(self):
        rid = self.open()
        st = self.raw_stub("tenant-c0")
        sp = dict(self.fed.round_spec(rid)["spec"], base_sha256=self.fed.round_spec(rid)["base_sha256"])
        good_text, good_sig = protocol.build_update(rid, "c0", sp["base_sha256"], 100, np.zeros(SPEC.size), float(sp["clip_norm"]), float(sp["epsilon"]),
                                                    float(sp["delta"]), "n1", self.keys["c0"][0])

        def code(text, sig):
            with self.assertRaises(grpc.RpcError) as cm:
                st.Submit(pb.SubmitRequest(envelope=text.encode(), signature_hex=sig), timeout=10)
            return cm.exception.code(), cm.exception.details()
        self.assertEqual(code("not json at all", good_sig)[0], grpc.StatusCode.INVALID_ARGUMENT)
        c, why = code(good_text, "00" * 64)
        self.assertEqual((c, why), (grpc.StatusCode.PERMISSION_DENIED, "bad signature"))
        stale_text, stale_sig = protocol.build_update(rid + 5, "c0", sp["base_sha256"], 100, np.zeros(SPEC.size), 1.0, float(sp["epsilon"]),
                                                      float(sp["delta"]), "n2", self.keys["c0"][0])
        self.assertEqual(code(stale_text, stale_sig), (grpc.StatusCode.FAILED_PRECONDITION, "round is not open"))
        self.assertEqual(st.Submit(pb.SubmitRequest(envelope=good_text.encode(), signature_hex=good_sig), timeout=10).status, "accepted")
        self.assertEqual(code(good_text, good_sig), (grpc.StatusCode.FAILED_PRECONDITION, "duplicate update for this round"))
        with self.assertRaises(grpc.RpcError) as cm:                     # bounded message size
            st.Submit(pb.SubmitRequest(envelope=b"x" * (service.MAX_MESSAGE + 1024), signature_hex=good_sig), timeout=30)
        self.assertEqual(cm.exception.code(), grpc.StatusCode.RESOURCE_EXHAUSTED)
        why = [r["detail"]["reason"] for r in q("SELECT detail FROM fl_events WHERE event = 'update_refused' ORDER BY event_id")]
        self.assertIn("bad signature", why)
        self.assertIn("duplicate update for this round", why)

    def test_the_sidecar_refuses_a_model_that_is_not_signed_by_the_trusted_key(self):
        rid = self.open()
        wrong = merkle.generate_keypair()[1]
        with self.assertRaises(ClientError):
            self.sidecar("c0", trusted_model_pub=wrong).step()
        self.assertEqual(q("SELECT count(*) AS n FROM fl_updates WHERE round_id = %s", rid)[0]["n"], 0)

    def test_attackers_over_the_wire_do_not_poison_the_model(self):
        before = self.auroc()
        rid = self.open()
        for i in range(8):
            sc = self.sidecar("c%d" % i)
            if i < 2:                                                    # two compromised sidecars submit the opposite of their honest update
                real = sc.client.participate
                def flipped(X, r, spec, pkg, real=real, i=i):
                    t, s = real(X, r, spec, pkg)
                    u = protocol.decode_update(json.loads(t)["update"], SPEC.size)
                    return protocol.build_update(r, "c%d" % i, spec["base_sha256"], len(X), -u, float(spec["clip_norm"]), float(spec["epsilon"]),
                                                 float(spec["delta"]), "flip%d" % i, self.keys["c%d" % i][0])
                sc.client.participate = flipped
            self.assertEqual(sc.step(), "accepted")
        res = self.fed.close_round(rid)
        self.assertEqual(res["state"], "closed")
        self.assertGreater(self.auroc(), before + 0.05)
        trust = res["trust"]
        self.assertTrue(all(trust["c%d" % i] < trust["c7"] for i in range(2)))


class Rounds(Base):
    def sched(self, **kw):
        kw.setdefault("interval_s", 3600); kw.setdefault("window_s", 600); kw.setdefault("min_clients", 3); kw.setdefault("privacy", "none"); kw.setdefault("lr", 0.1)
        return service.Scheduler(self.fed, **kw)

    def age(self, hours=2):
        q("UPDATE fl_rounds SET opened_at = opened_at - make_interval(hours => %s), closed_at = closed_at - make_interval(hours => %s)", hours, hours)

    def test_no_round_opens_until_enough_participants_are_enrolled(self):
        q("DELETE FROM fl_clients WHERE client_id NOT IN ('c0', 'c1')")
        self.assertIsNone(self.sched().tick())
        self.assertEqual(q("SELECT count(*) AS n FROM fl_rounds")[0]["n"], 0)

    def test_opens_a_round_then_closes_it_as_soon_as_everyone_has_submitted(self):
        s = self.sched()
        out = s.tick()
        self.assertEqual(out["state"], "opened")
        self.assertIsNone(s.tick())                                      # waiting for participants, window not over
        for i in range(8):
            if i < 7:
                self.assertEqual(self.sidecar("c%d" % i).step(), "accepted")
        self.assertIsNone(s.tick())                                      # 7 of 8 and the window is still open
        self.assertEqual(self.sidecar("c7").step(), "accepted")
        res = s.tick()
        self.assertEqual((res["state"], res["new_version"]), ("closed", 2))

    def test_the_interval_gates_the_next_round(self):
        s = self.sched()
        s.tick()
        for i in range(8):
            self.sidecar("c%d" % i).step()
        self.assertEqual(s.tick()["state"], "closed")
        self.assertIsNone(s.tick())                                      # just closed: not yet time
        self.age(2)
        self.assertEqual(s.tick()["state"], "opened")                    # two hours later it is

    def test_a_round_that_nobody_finishes_fails_at_the_window_and_keeps_the_old_model(self):
        s = self.sched()
        s.tick()
        self.sidecar("c0").step()
        q("UPDATE fl_rounds SET opened_at = opened_at - interval '11 minutes'")
        res = s.tick()
        self.assertEqual(res["state"], "failed")
        self.assertIn("only 1 update(s), 3 required", res["reason"])
        self.assertEqual(self.fed.latest_model()["version"], 1)

    def test_a_cohort_too_small_for_central_privacy_runs_no_federation(self):
        s = self.sched(privacy="central")
        s.tick()
        for i in range(8):
            self.sidecar("c%d" % i).step()
        res = s.tick()
        self.assertEqual(res["state"], "failed")
        self.assertIn("too small", res["reason"])
        self.assertEqual(self.fed.latest_model()["version"], 1)          # no unprivate release of a model


class Tools(unittest.TestCase):
    def test_sidecar_data_excludes_rule_flagged_and_labelled_attack_windows_and_splits_in_blocks(self):
        from unittest import mock
        from fl import sidecar
        ids = np.arange(100, 140)                                   # 2 s windows: [200, 202) ... [278, 280)
        X = np.arange(40 * 3, dtype=float).reshape(40, 3)
        flagged = np.zeros(40, bool); flagged[0] = True             # a rule hit
        with mock.patch("fl.features.windows", return_value=(ids, X, flagged)):
            got = sidecar.local_windows(None, "t", 1, 0, None, None, exclude=[("scan", 230, 240)])
            ids_kept = sorted(set(ids) - {100} - {w for w in ids if w * 2 < 244 and (w + 1) * 2 > 229})
            self.assertEqual(len(got), len(ids_kept))
            self.assertTrue(all(row[0] // 3 + 100 in ids_kept for row in got))
            b0 = sidecar.local_windows(None, "t", 1, 0, None, "0/4", exclude=[("scan", 230, 240)])
            b3 = sidecar.local_windows(None, "t", 1, 0, None, "3/4", exclude=[("scan", 230, 240)])
            self.assertLess(b0[:, 0].max(), b3[:, 0].min())          # blocks are contiguous slices of time
            self.assertEqual(len(sidecar.local_windows(None, "t", 1, 0, 250, None)), len([w for w in ids if (w + 1) * 2 <= 250 and w != 100]))
            with self.assertRaises(ClientError):
                sidecar.local_windows(None, "t", 1, 0, 150, None)    # nothing before 150: refuses instead of training on nothing

    def test_evaluate_models_scores_each_version_on_attack_vs_benign(self):
        from fl import cli
        r = np.random.default_rng(3)
        benign, bad = synth.benign(A, 300, r), synth.malicious(A, 150, r)
        X = np.vstack([benign, bad])
        attack = np.array([False] * 300 + [True] * 150)
        phases = np.array([""] * 300 + ["scan"] * 75 + ["flood"] * 75, dtype=object)
        mean, std = benign.mean(0), np.maximum(benign.std(0), 1e-6)
        p1 = SPEC.init(0)
        p2 = model.train(SPEC, p1, (benign - mean) / std, epochs=40, lr=0.1, seed=1)
        rows = cli.evaluate_models([(1, p1, mean, std), (2, p2, mean, std)], X, attack, phases)
        self.assertEqual([x["version"] for x in rows], [1, 2])
        self.assertGreater(rows[1]["auroc"], rows[0]["auroc"] + 0.05)
        self.assertEqual(set(rows[1]["phases"]), {"scan", "flood"})


if __name__ == "__main__":
    unittest.main()
