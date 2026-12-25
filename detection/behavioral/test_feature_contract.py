"""WI-DE-01: the feature contract matches the code. Run with the CI environment (PYTHONPATH=.:detection:pipeline GHOST_INTERNAL_SECRET=x)."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from behavioral import features as F

FIELDS = {"status", "platform", "source", "unit", "scaling", "missing", "caveat"}


def test_contract_covers_exactly_the_17_features_with_every_field():
    assert list(F.FEATURE_CONTRACT) == F.BEHAVIORAL_FEATURES
    for k, v in F.FEATURE_CONTRACT.items():
        assert set(v) == FIELDS, k
        for f in FIELDS - {"caveat"}:
            assert v[f].strip(), (k, f)
        assert v["status"] in ("measured", "proxy", "estimated", "unavailable"), k
        if v["status"] != "measured":
            assert v["caveat"].strip(), "%s is not plainly measured, so it must say why" % k


def test_status_agrees_with_the_declared_constants():
    assert {k for k, v in F.FEATURE_CONTRACT.items() if v["status"] == "unavailable"} == set(F.UNAVAILABLE_FEATURES)
    assert {k for k, v in F.FEATURE_CONTRACT.items() if v["status"] == "estimated"} == set(F.ESTIMATED_FEATURES)


def test_missing_input_is_zero_for_every_feature_as_the_contract_says():
    v = F.FeatureWindow("e").compute()
    assert all(v[k] == 0.0 for k in F.BEHAVIORAL_FEATURES)


def test_scaling_claims_hold():
    w = F.FeatureWindow("e")
    for i in range(3):
        w.add_event({"type": "exec", "pid": 100 + i, "ppid": 1, "path": "/usr/bin/ls"})
    c = w.compute()
    assert abs(c["proc_spawn_rate"] - 3 / 0.25) < 1e-9            # per minute from a 15 s window
    assert abs(c["proc_spawn_diversity"] - 3 * 240) < 1e-6        # per hour = count x 240
    w2 = F.FeatureWindow("e")
    w2.add_event({"type": "connect", "daddr": "1.2.3.4"})
    assert abs(w2.compute()["network_bytes_out"] - 1 * 1500 / 0.25) < 1e-9     # an estimate: connects x 1500


def test_the_documented_caveats_are_real():
    w = F.FeatureWindow("e")
    w.add_event({"type": "exec", "pid": 1, "ppid": 0, "path": "/bin/bash"})              # a LOLBin launch
    w.add_event({"type": "open", "flags": 0, "path": "/dev/urandom"})                    # an entropy read
    c = w.compute()
    assert c["file_write_rate"] > 0, "file_write_rate includes LOLBin launches and entropy reads"
    w2 = F.FeatureWindow("e")
    w2.add_event({"type": "process_exec", "comm": "vssadmin.exe", "pid": 5, "ppid": 4})
    assert w2.compute()["shadow_delete_ct"] == 0.0, "'.exe' comm never matches today"
    w3 = F.FeatureWindow("e")
    w3.add_event({"type": "exec", "comm": "vssadmin", "pid": 5, "ppid": 4})
    assert w3.compute()["shadow_delete_ct"] == 1.0
    w4 = F.FeatureWindow("e")
    w4.add_event({"type": "auth_failure", "daddr": "9.9.9.9"})
    assert w4.compute()["auth_failure_rate"] == 240.0


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_"):
            f(); print("ok", n)
