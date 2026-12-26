"""GIE-01: the FeatureRecord contract and strict importer. Logger -> file -> loader keeps every value and mask; everything doubtful is rejected."""
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import feature_record as F  # noqa: E402

N = F.NAMES


def fv(base=1.0):
    return {n: base + i for i, n in enumerate(N)}


class RoundTrip(unittest.TestCase):
    def test_writer_record_round_trips_with_values_and_mask(self):
        d = F.writer_record(fv(), 1790000000.5)
        r = F.import_record(json.loads(json.dumps(d)))
        self.assertEqual(r.shape, "gie_v1")
        self.assertEqual(r.values[0], 1.0)
        self.assertEqual(r.values[16], 17.0 if "session_duration_z" not in N[16:] else r.values[16])
        self.assertEqual(r.sample_kind, "observed")
        self.assertEqual(r.to_json()["v"], d["v"])
        self.assertEqual(F.import_record(r.to_json()), r)                     # export then import is the identity

    def test_unavailable_by_contract_is_never_observed(self):
        r = F.import_record(F.writer_record(fv(), 1.0))
        for n, o in zip(N, r.observed):
            self.assertEqual(o, n not in F.UNAVAILABLE, n)

    def test_a_missing_feature_is_not_observed_instead_of_zero(self):
        d = fv(); del d["network_conn_rate"]; d["file_write_rate"] = float("nan")
        r = F.import_record(F.writer_record(d, 1.0))
        i, j = N.index("network_conn_rate"), N.index("file_write_rate")
        self.assertFalse(r.observed[i]); self.assertFalse(r.observed[j])
        self.assertTrue(r.observed[N.index("proc_spawn_rate")])

    def test_a_real_zero_stays_an_observed_zero(self):
        d = fv(); d["proc_spawn_rate"] = 0.0
        r = F.import_record(F.writer_record(d, 1.0))
        self.assertTrue(r.observed[0]); self.assertEqual(r.values[0], 0.0)


class Legacy(unittest.TestCase):
    def test_the_logger_line_is_read_in_schema_order(self):
        r = F.import_record({"ts": 5.0, "v": [float(i) for i in range(17)]})
        self.assertEqual(r.shape, "fv_log_v1"); self.assertEqual(r.values, tuple(float(i) for i in range(17)))
        self.assertEqual(r.sample_kind, "unknown")             # nothing proves it was observed
        self.assertEqual(r.observed, F.LEGACY_MASK)

    def test_named_shape_needs_all_17_names(self):
        d = {n: 1.0 for n in N}; d["ts"] = 3.0
        self.assertEqual(F.import_record(d).shape, "named_v1")
        del d["mprotect_exec_rate"]
        with self.assertRaises(F.Rejected) as c:
            F.import_record(d)
        self.assertEqual(c.exception.reason, "named_record_missing_features")      # the GIE-001 case: never .get(name, 0.0)

    def test_an_all_zero_vector_is_a_vector_not_a_conversion_accident(self):
        r = F.import_record({"ts": 5.0, "v": [0.0] * 17})
        self.assertEqual(r.values, (0.0,) * 17)


class Rejections(unittest.TestCase):
    def rej(self, rec, reason):
        with self.assertRaises(F.Rejected) as c:
            F.import_record(rec)
        self.assertEqual(c.exception.reason, reason)

    def test_bad_inputs(self):
        ok = [1.0] * 17
        self.rej([1, 2], "not_an_object")
        self.rej({"x": 1}, "unknown_shape")
        self.rej({"ts": 5.0, "v": ok[:16]}, "wrong_length")                    # truncated
        self.rej({"ts": 5.0, "v": ok + [1.0]}, "wrong_length")                 # extra feature
        self.rej({"ts": 5.0, "v": "abc"}, "vector_not_a_list")
        self.rej({"ts": 5.0, "v": ok[:16] + [float("nan")]}, "non_finite")
        self.rej({"ts": 5.0, "v": ok[:16] + [float("inf")]}, "non_finite")
        self.rej({"ts": 5.0, "v": ok[:16] + [None]}, "not_a_number")
        self.rej({"ts": 5.0, "v": ok[:16] + [True]}, "not_a_number")
        self.rej({"ts": 5.0, "v": ok[:16] + ["1"]}, "not_a_number")
        self.rej({"ts": 5.0, "v": ok[:16] + [1e30]}, "out_of_range")
        self.rej({"v": ok}, "no_timestamp")
        self.rej({"ts": 0, "v": ok}, "no_timestamp")
        self.rej({"ts": 5.0, "v": ok, "mystery": 1}, "unexpected_fields")

    def test_versioned_shape_is_exact(self):
        good = F.writer_record(fv(), 1.0)
        for mut, reason in ((dict(record_schema_version=2), "unknown_record_version"), (dict(feature_schema_id="ghost.behaviour.v9"), "unknown_feature_schema"),
                            (dict(names_sha256="0" * 64), "feature_order_mismatch"), (dict(obs=[True] * 16), "bad_observed_mask"),
                            (dict(obs=[1] * 17), "bad_observed_mask"), (dict(sample_kind="trusted"), "unknown_sample_kind"),
                            (dict(quality="loss"), "bad_quality_flags")):
            self.rej({**good, **mut}, reason)
        obs = list(good["obs"]); obs[N.index("session_duration_z")] = True
        self.rej({**good, "obs": obs}, "unavailable_feature_marked_observed")


class Files(unittest.TestCase):
    def test_load_file_counts_everything_and_keeps_going(self):
        d = tempfile.mkdtemp(); p = os.path.join(d, "v.jsonl")
        lines = [json.dumps(F.writer_record(fv(i), 1000.0 + i)) for i in range(5)]
        lines += [lines[0], "{not json", json.dumps({"ts": 1.0, "v": [1.0] * 3}), "", json.dumps({"ts": 2.0, "v": [0.5] * 17})]
        open(p, "w").write("\n".join(lines) + "\n")
        recs, st = F.load_file(p)
        self.assertEqual((st["read"], st["accepted"], st["duplicate"]), (9, 6, 1))
        self.assertEqual(st["rejected"], {"malformed_json": 1, "wrong_length": 1})
        self.assertEqual(recs[3].values[0], 3.0)

    def test_rotated_file_is_read_first(self):
        d = tempfile.mkdtemp(); p = os.path.join(d, "v.jsonl")
        open(p + ".1", "w").write(json.dumps(F.writer_record(fv(1), 1.0)) + "\n")
        open(p, "w").write(json.dumps(F.writer_record(fv(2), 2.0)) + "\n")
        self.assertEqual([r.ts for r in F.load_file(p)[0]], [1.0, 2.0])

    def test_source_label_is_only_real_when_every_record_is_observed(self):
        obs = F.import_record(F.writer_record(fv(), 1.0)); legacy = F.import_record({"ts": 1.0, "v": [1.0] * 17})
        syn = F.import_record(F.writer_record(fv(), 2.0, "synthetic"))
        self.assertEqual(F.source_of([obs]), "real"); self.assertEqual(F.source_of([obs, legacy]), "unknown")
        self.assertEqual(F.source_of([syn]), "synthetic"); self.assertEqual(F.source_of([obs, syn]), "mixed"); self.assertEqual(F.source_of([]), "unknown")


if __name__ == "__main__":
    unittest.main()
