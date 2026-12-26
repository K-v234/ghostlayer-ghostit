import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as S
from model_pipeline.gie import lifecycle as L, shadow as SH

SCHEMA = "ghost.behaviour.v2"
def pem_priv(k): return k.private_bytes(S.Encoding.PEM, S.PrivateFormat.PKCS8, S.NoEncryption())
def pem_pub(k): return k.public_key().public_bytes(S.Encoding.PEM, S.PublicFormat.SubjectPublicKeyInfo)
MAN = dict(model_name="m", feature_schema_id=SCHEMA, label_schema="gie.labels.v1", training_commit="abc", dependencies={"numpy": "x"},
           datasets=[{"sha256": "d1"}], sample_counts={"benign": 10}, evaluation_report_sha256="e1", metrics={"recall": .5},
           thresholds={"t": 1.0}, intended_use="shadow only", limitations="synthetic")

class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        sk = Ed25519PrivateKey.generate()                      # throwaway keys: never a production key
        self.priv = os.path.join(self.d, "sign.pem"); self.pub = os.path.join(self.d, "sign.pub")
        open(self.priv, "wb").write(pem_priv(sk)); open(self.pub, "wb").write(pem_pub(sk))
        ak = Ed25519PrivateKey.generate(); self.ak = ak
        self.appr = os.path.join(self.d, "approvers.json")
        json.dump({"approvers": {"alice": pem_pub(ak).decode()}}, open(self.appr, "w"))
        self.ver = L.ed25519_verifier(self.pub); self.sign = L.ed25519_signer(self.priv)
        self.reg = L.Registry(os.path.join(self.d, "reg"), "m")
        self.n = 0

    def art(self, content):
        p = os.path.join(self.d, "a%d.onnx" % self.n); self.n += 1
        open(p, "wb").write(content); return p

    def to_shadow(self, content=b"model-A", gate_pass=True):
        v = self.reg.create_candidate(self.art(content), dict(MAN))
        self.reg.start_shadow(v)
        self.reg.record_shadow(v, {"r": 1}, {"pass": gate_pass, "reasons": []})
        return v

    def approve(self, v, who="alice", key=None):
        m = self.reg.manifest(v)
        ap = {"approver": who, "scope": "activate", "ts": "2026-12-26", "reason": "ok"}
        sig = (key or self.ak).sign(L.approval_body(m, ap)).hex()
        self.reg.approve(v, ap, sig, self.appr)

    def ready(self, content=b"model-A"):
        v = self.to_shadow(content); self.approve(v)
        self.sign(os.path.join(self.reg.vdir(v), "model.onnx"), v)
        return v

    def act(self, v): return self.reg.activate(v, verifier=self.ver, runtime_schema_id=SCHEMA, approvers_path=self.appr)

    def test_incomplete_manifest_refused(self):
        m = dict(MAN); del m["limitations"]
        with self.assertRaises(L.LifecycleError): self.reg.create_candidate(self.art(b"x"), m)

    def test_bad_transition(self):
        v = self.reg.create_candidate(self.art(b"x"), dict(MAN))
        with self.assertRaises(L.LifecycleError): self.reg.transition(v, "active")

    def test_signed_is_not_approved(self):
        v = self.to_shadow(); self.sign(os.path.join(self.reg.vdir(v), "model.onnx"), v)
        with self.assertRaises(L.LifecycleError): self.act(v)

    def test_approval_needs_gate_and_listed_signer(self):
        v = self.to_shadow(gate_pass=False)
        with self.assertRaises(L.LifecycleError): self.approve(v)
        v2 = self.to_shadow(b"B")
        with self.assertRaises(L.LifecycleError): self.approve(v2, key=Ed25519PrivateKey.generate())
        with self.assertRaises(L.LifecycleError): self.approve(v2, who="mallory")

    def test_activate_and_legacy_default(self):
        self.assertEqual(self.reg.mode(), "legacy_active")
        v = self.ready(); self.act(v)
        self.assertEqual(self.reg.active()["version"], v); self.assertEqual(self.reg.mode(), "approved_active")

    def test_tamper_and_schema_and_version_mismatch(self):
        v = self.ready()
        p = os.path.join(self.reg.vdir(v), "model.onnx"); open(p, "ab").write(b"x")
        with self.assertRaises(L.LifecycleError): self.act(v)
        v2 = self.to_shadow(b"B"); self.approve(v2)
        self.sign(os.path.join(self.reg.vdir(v2), "model.onnx"), v2 + 5)      # signed version != registry version
        with self.assertRaises(L.LifecycleError): self.act(v2)
        with self.assertRaises(L.LifecycleError):
            self.reg.activate(v2, verifier=self.ver, runtime_schema_id="ghost.behaviour.v1", approvers_path=self.appr)

    def test_unsigned_refused(self):
        v = self.to_shadow(); self.approve(v)
        with self.assertRaises(L.LifecycleError): self.act(v)

    def test_floor_write_failure_blocks_activation(self):
        v = self.ready()
        orig = L._jw
        def boom(path, obj):
            if path.endswith("floor.json"): raise OSError("disk full")
            return orig(path, obj)
        L._jw = boom
        try:
            with self.assertRaises(L.LifecycleError): self.act(v)
        finally: L._jw = orig
        self.assertIsNone(self.reg.active())

    def test_new_candidate_never_below_floor(self):
        v = self.ready(); self.act(v)
        v2 = self.reg.create_candidate(self.art(b"n"), dict(MAN)); self.assertGreater(v2, v)

    def test_rollback_reinstalls_verified_older_model_under_higher_version(self):
        v1 = self.ready(b"A"); self.act(v1)
        v2 = self.ready(b"B"); self.act(v2)
        self.assertEqual(self.reg.active()["version"], v2)
        nv = self.reg.rollback(verifier=self.ver, signer=self.sign, runtime_schema_id=SCHEMA)
        a = self.reg.active(); self.assertEqual(a["version"], nv); self.assertGreater(nv, v2)
        self.assertEqual(open(os.path.join(self.reg.vdir(nv), "model.onnx"), "rb").read(), b"A")
        self.assertEqual(self.ver(os.path.join(self.reg.vdir(nv), "model.onnx"))["model_version"], nv)
        self.assertGreaterEqual(self.reg.floor(), nv)

    def test_rollback_refuses_tampered_known_good(self):
        v1 = self.ready(b"A"); self.act(v1); v2 = self.ready(b"B"); self.act(v2)
        open(os.path.join(self.reg.vdir(v1), "model.onnx"), "ab").write(b"x")
        before = self.reg.active()
        with self.assertRaises(L.LifecycleError): self.reg.rollback(verifier=self.ver, signer=self.sign, runtime_schema_id=SCHEMA)
        self.assertEqual(self.reg.active(), before)

    def test_rollback_without_known_good(self):
        v = self.ready(); self.act(v)
        with self.assertRaises(L.LifecycleError): self.reg.rollback(verifier=self.ver, signer=self.sign, runtime_schema_id=SCHEMA)

    def test_kill_switch_blocks_activation(self):
        v = self.ready(); self.reg.kill_switch("alice")
        self.assertEqual(self.reg.mode(), "disabled")
        with self.assertRaises(L.LifecycleError): self.act(v)

    def test_corrupt_state_fails_closed(self):
        v = self.ready(); open(self.reg.p("floor.json"), "w").write("{nope")
        with self.assertRaises(L.LifecycleError): self.act(v)

    def test_atomic_write_leaves_no_temp(self):
        L.atomic_write(os.path.join(self.d, "x.json"), b"{}")
        self.assertEqual([f for f in os.listdir(self.d) if ".tmp." in f], [])

class Sh(unittest.TestCase):
    def test_candidate_failure_is_unavailable_not_zero_and_active_unaffected(self):
        d = tempfile.mkdtemp(); lp = os.path.join(d, "s.jsonl")
        calls = {"n": 0}
        def cand(v, o):
            calls["n"] += 1
            if calls["n"] == 1: raise RuntimeError("x")
            if calls["n"] == 2: return None
            if calls["n"] == 3: return float("nan")
            return 0.5 + v[0]
        r = SH.ShadowRunner(cand, lambda v, o: v[0], lp, model_id="m:2", schema_id="s")
        outs = [r.observe([float(i)], [True], window_id=str(i)) for i in range(8)]
        self.assertEqual(outs, [float(i) for i in range(8)])             # caller always gets the active score
        s = SH.summarize(lp, 3.0, 3.0)
        self.assertEqual(s["candidate_unavailable"], 3); self.assertEqual(s["candidate_ok"], 5)
        rows = [json.loads(l) for l in open(lp)]
        self.assertTrue(all(x["candidate"] is None for x in rows[:3]))
        r.disable(); r.observe([1.0], [True]); self.assertEqual(len(open(lp).readlines()), 8)

    def test_gate_blocks_without_policy_and_evaluates_with(self):
        self.assertTrue(SH.evaluate_gate({}, {}, {}, {}, True)["blocked"])
        pol = dict(min_shadow_windows=5, min_availability=.9, max_p99_ms=50, max_alert_ratio_vs_active=2, min_recall_delta_vs_baseline=0,
                   max_fp_per_endpoint_day_ratio=1.5, require_claims_allowed=True, required_schema_id="s")
        sh = {"windows": 10, "availability": 1.0, "schemas": ["s"], "latency_ms": {"p99": 1}, "alerts_active": 2, "alerts_candidate": 2}
        good = {"recall": .6, "false_positives_per_endpoint_day": 1.0}; base = {"recall": .5, "false_positives_per_endpoint_day": 1.0}
        self.assertTrue(SH.evaluate_gate(sh, good, base, pol, True)["pass"])
        self.assertFalse(SH.evaluate_gate(sh, good, base, pol, False)["pass"])          # synthetic labels can never pass
        self.assertFalse(SH.evaluate_gate(sh, {"recall": .4, "false_positives_per_endpoint_day": 1.0}, base, pol, True)["pass"])
        self.assertFalse(SH.evaluate_gate(dict(sh, availability=.5), good, base, pol, True)["pass"])

    def test_no_action_path_imports(self):
        import ast
        mods = set()
        for f in (SH.__file__, L.__file__):
            for n in ast.walk(ast.parse(open(f).read())):
                if isinstance(n, ast.Import): mods |= {x.name.split(".")[0] for x in n.names}
                elif isinstance(n, ast.ImportFrom) and n.module: mods.add(n.module.split(".")[0])
        for bad in ("gcrf", "control", "causal_engine", "subprocess", "socket", "requests", "urllib", "http"):
            self.assertNotIn(bad, mods)

if __name__ == "__main__": unittest.main()
