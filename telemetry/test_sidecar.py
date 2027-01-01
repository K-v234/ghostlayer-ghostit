import copy, glob, json, os, random, unittest

from telemetry import linux_adapter as L, windows_adapter as W, sidecar as S
from telemetry.availability import Availability as A, Field
from telemetry.conformance import SCENARIOS
from telemetry.record import CanonicalRecord
from telemetry.registry import FIELD_BY_NAME

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "sidecar_v1")
K = ("t", "e", "id1")


def _all_records():
    for _n, ln, wn, _c in SCENARIOS:
        yield L.adapt(ln)
        yield W.adapt(wn)


def _same(a, b):
    tc = unittest.TestCase()
    tc.assertEqual((a.native_type, a.native_payload), (b.native_type, b.native_payload))
    for n in FIELD_BY_NAME:
        x, y = a.get(n), b.get(n)
        tc.assertEqual((x.state, x.value, x.provenance, x.native_name, x.note), (y.state, y.value, y.provenance, y.native_name, y.note), n)


class RoundTrip(unittest.TestCase):
    def test_every_scenario_round_trips_through_json(self):
        for r in _all_records():
            d = json.loads(json.dumps(S.to_sidecar(r, *K)))
            _same(r, S.from_sidecar(d))

    def test_every_contract_field_is_written_even_when_missing(self):
        d = S.to_sidecar(L.adapt(SCENARIOS[0][1]), *K)
        self.assertEqual(set(d["fields"]), set(FIELD_BY_NAME))
        self.assertTrue(any(f["state"] == "missing" or f["state"] == "unsupported" for f in d["fields"].values()))

    def test_zero_and_missing_stay_distinct(self):
        rec = CanonicalRecord("exec", {"event_type": "exec"}, {"pid": Field(A.OBSERVED_ZERO, 0)})
        out = S.from_sidecar(json.loads(json.dumps(S.to_sidecar(rec, *K))))
        self.assertIs(out.get("pid").state, A.OBSERVED_ZERO)
        self.assertEqual(out.get("pid").value, 0)
        self.assertIs(out.get("uid").state, A.MISSING)
        self.assertIsNone(out.get("uid").value)
        d = S.to_sidecar(rec, *K)
        self.assertNotIn("value", d["fields"]["uid"])

    def test_native_payload_is_not_changed_and_not_aliased(self):
        nat = copy.deepcopy(SCENARIOS[0][1])
        rec = L.adapt(nat)
        d = S.to_sidecar(rec, *K)
        d["native_payload"]["pid"] = 999
        self.assertEqual(rec.native_payload["pid"], nat["pid"])

    def test_digest_is_deterministic_and_sensitive(self):
        d = S.to_sidecar(L.adapt(SCENARIOS[0][1]), *K)
        self.assertEqual(S.digest(d), S.digest(copy.deepcopy(d)))
        e = copy.deepcopy(d); e["fields"]["pid"]["note"] = "x"
        self.assertNotEqual(S.digest(d), S.digest(e))


class Refusals(unittest.TestCase):
    def setUp(self):
        self.d = S.to_sidecar(L.adapt(SCENARIOS[0][1]), *K)

    def test_key_parts_are_required(self):
        for bad in (("", "e", "i"), ("t", "", "i"), ("t", "e", ""), ("t", "e", None)):
            with self.assertRaises(ValueError):
                S.to_sidecar(L.adapt(SCENARIOS[0][1]), *bad)

    def test_unknown_major_and_foreign_schema(self):
        for s in ("ghost.canonical.sidecar.v2", "other.v1", "ghost.canonical.sidecar.vx", None, 3):
            d = dict(self.d, schema=s)
            with self.assertRaises(ValueError):
                S.from_sidecar(d)

    def test_unknown_field_and_bad_state_and_bad_value_rules(self):
        for mut in (lambda d: d["fields"].__setitem__("zz_unknown", {"state": "observed", "value": 1}),
                    lambda d: d["fields"]["pid"].__setitem__("state", "bogus"),
                    lambda d: d["fields"]["pid"].__setitem__("state", "missing"),      # missing must not carry a value
                    lambda d: d["fields"]["pid"].__setitem__("provenance", "guess")):
            d = copy.deepcopy(self.d); mut(d)
            with self.assertRaises(ValueError):
                S.from_sidecar(d)

    def test_oversize_native_payload_refused(self):
        rec = CanonicalRecord("exec", {"event_type": "exec", "blob": "x" * (S.MAX_NATIVE_BYTES + 1)}, {})
        with self.assertRaises(ValueError):
            S.to_sidecar(rec, *K)

    def test_unknown_top_level_keys_are_ignored(self):
        d = dict(self.d, added_in_minor="ok")
        _same(S.from_sidecar(d), S.from_sidecar(self.d))

    def test_non_mapping_and_missing_parts(self):
        with self.assertRaises(TypeError):
            S.from_sidecar([])
        for k in ("native_type", "native_payload", "fields", "tenant_id"):
            d = dict(self.d); d.pop(k)
            with self.assertRaises(ValueError):
                S.from_sidecar(d)

    def test_fuzz_never_raises_anything_but_value_or_type_error(self):
        rnd = random.Random(7)  # nosec B311
        junk = (None, 0, -1, "", "x", [], {}, 1.5, True)
        for _ in range(300):
            d = copy.deepcopy(self.d)
            tgt = rnd.choice(["schema", "tenant_id", "native_type", "native_payload", "fields", "event_id"])
            d[tgt] = rnd.choice(junk)
            try:
                S.from_sidecar(d)
            except (ValueError, TypeError):
                pass


class Drift(unittest.TestCase):
    def test_registry_drift_is_informational(self):
        d = S.to_sidecar(L.adapt(SCENARIOS[0][1]), *K)
        self.assertFalse(S.registry_drift(d))
        d["canonical_type"] = "something_old"
        self.assertTrue(S.registry_drift(d))
        S.from_sidecar(d)          # still decodes; the stored native_type is authoritative


class Fixtures(unittest.TestCase):
    """The v1 fixtures are frozen: a later change to the format must still read them and must not change their digest."""
    def test_manifest_matches_files_and_every_fixture_decodes(self):
        man = json.load(open(os.path.join(FIX, "MANIFEST.json")))
        files = sorted(os.path.basename(p) for p in glob.glob(os.path.join(FIX, "*.json")) if not p.endswith("MANIFEST.json"))
        self.assertEqual(files, sorted(man))
        self.assertEqual(len(files), 2 * len(SCENARIOS))
        for fn in files:
            d = json.load(open(os.path.join(FIX, fn)))
            self.assertEqual(S.digest(d), man[fn], fn)
            rec = S.from_sidecar(d)
            self.assertEqual(S.to_sidecar(rec, d["tenant_id"], d["endpoint_id"], d["event_id"]), d, fn)


if __name__ == "__main__":
    unittest.main()
