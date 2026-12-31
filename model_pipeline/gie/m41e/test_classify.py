import json
import random
import unittest

from model_pipeline.gie.m41e import classify as K
from model_pipeline.gie.m41e import fixtures as X
from model_pipeline.gie.m41e import tally as T
from model_pipeline.gie.m41e import view as W
from model_pipeline.gie.m41e import vocab as V
from model_pipeline.gie.m41e.fixtures import ev


def classify(platform, events):
    v = W.PlatformView(platform)
    for e in sorted(events, key=lambda e: e["ts"]):
        v.feed(e)
    return v.finish()


def states(platform, events):
    return K.states(classify(platform, events))


def connects(n, with_dst, base=0.0):
    return [ev(base + 0.01 * i, "connect", "curl", pid=10, daddr=("1.2.3.%d:443" % (i % 250) if i < with_dst else "")) for i in range(n)]


def writes(n, at_limit, platform="windows", base=0.0):
    t = "file_write" if platform == "windows" else "open"
    out = []
    for i in range(n):
        p = ("C:\\x\\" + "y" * 60 if i < at_limit else "C:\\x\\f%d.docx" % i)[:55] if i < at_limit else "C:\\x\\f%d.docx" % i
        out.append(ev(base + 0.01 * i, t, "w", pid=3, file=p, flags=1))
    return out


class FiveStates(unittest.TestCase):
    def test_time_features_unavailable_even_with_lots_of_events(self):
        for plat, f in (("linux", X.linux_stream), ("windows", X.windows_stream)):
            s = states(plat, f())
            self.assertEqual(s["active_hours_deviation"], K.UNAVAILABLE)
            self.assertEqual(s["session_duration_z"], K.UNAVAILABLE)

    def test_time_features_say_why(self):
        rec = classify("linux", X.linux_stream())
        for n in ("active_hours_deviation", "session_duration_z"):
            self.assertTrue(any("contract" in r and "session history" in r for r in rec[n]["reason"]))

    def test_plain_leaf_rule(self):
        self.assertTrue(T._plain_leaf("/usr/bin/python3"))
        self.assertTrue(T._plain_leaf("C:\\Program Files\\x\\cmd.exe"))        # a space in a directory does not stop the extractor matching the leaf
        self.assertTrue(T._plain_leaf("cmd.exe"))
        self.assertFalse(T._plain_leaf('"C:\\x\\a.exe"'))                        # a quoted command line never matches
        self.assertFalse(T._plain_leaf("cmd.exe /c dir"))
        self.assertFalse(T._plain_leaf(""))

    def test_destination_falls_back_to_path_like_the_live_extractor(self):
        evs = [ev(0.1 * i, "connect", "curl", pid=1, path="1.2.3.%d:80" % i) for i in range(10)]
        rec = classify("linux", evs)
        self.assertEqual(rec["network_dst_diversity"]["evidence"]["usable"], 10)

    def test_empty_stream_is_all_unavailable_not_all_zero(self):
        for plat in V.PLATFORMS:
            s = states(plat, [])
            self.assertEqual(set(s.values()), {K.UNAVAILABLE})

    def test_genuine_zero_when_input_exists_and_nothing_happened(self):
        evs = [ev(i * 0.1, "exec", "ls", pid=10 + i, ppid=1, file="/bin/ls", args="ls") for i in range(20)]
        s = states("linux", evs)
        self.assertEqual(s["lolbin_access_ct"], K.ZERO)          # exec paths were usable, none was a LOLBin
        self.assertEqual(s["shadow_delete_ct"], K.ZERO)          # program names were present, none was a listed name
        self.assertEqual(s["proc_spawn_rate"], K.NONZERO)
        self.assertEqual(s["auth_failure_rate"], K.UNAVAILABLE)  # no auth event at all: missing, never a genuine zero

    def test_missing_is_not_zero_in_the_masked_vector(self):
        v = W.PlatformView("linux", keep_vectors=True)
        for e in X.linux_stream():
            v.feed(e)
        rec = v.finish()
        vec = v.vectors[0][2]
        m = K.masked_vector(rec, vec)
        names = list(rec)
        self.assertIsNone(m[names.index("auth_failure_rate")])               # unavailable: no value at all
        self.assertEqual(m[names.index("shadow_delete_ct")], 0.0)            # genuine zero stays a number
        for n, a, b in zip(names, vec, m):
            if rec[n]["cls"] != K.UNAVAILABLE:
                self.assertEqual(a, b)

    def test_masked_vector_length_checked(self):
        rec = classify("linux", [])
        with self.assertRaises(ValueError):
            K.masked_vector(rec, [0.0] * 16)

    def test_nonzero(self):
        evs = [ev(0.1 * i, "exec", "python3", pid=10 + i, ppid=1, file="/usr/bin/python3", args="python3 x") for i in range(5)]
        self.assertEqual(states("linux", evs)["lolbin_access_ct"], K.NONZERO)

    def test_field_coverage_threshold_is_one_percent(self):
        ok = states("linux", connects(200, 198))        # 1.0 % missing: not more than the limit
        self.assertEqual(ok["network_dst_diversity"], K.NONZERO)
        bad = states("linux", connects(200, 195))       # 2.5 % missing
        self.assertEqual(bad["network_dst_diversity"], K.PARTIAL)
        self.assertEqual(bad["network_conn_rate"], K.NONZERO)     # the connection itself is still fully observed

    def test_path_limit_share_threshold(self):
        def share(at_limit):
            evs = []
            for i in range(100):
                p = ("C:\\" + "a" * 70)[:55] if i < at_limit else "C:\\f%d.docx" % i
                evs.append(ev(0.01 * i, "file_write", "w", pid=3, file=p))
            return states("windows", evs)["unique_file_ext_writes"]
        self.assertEqual(share(1), K.NONZERO)       # 1 % at the limit is not more than the limit
        self.assertEqual(share(2), K.PARTIAL)

    def test_ignored_event_names_make_it_partial(self):
        base = [ev(0.1, "open", "w", pid=3, file="/tmp/a.docx", flags=1), ev(0.2, "open", "w", pid=3, file="/tmp/b.docx", flags=1)]
        self.assertEqual(states("linux", base)["unique_file_ext_writes"], K.NONZERO)
        self.assertEqual(states("linux", base + [ev(0.3, "write", "w", pid=3, file="/tmp/c.docx")])["unique_file_ext_writes"], K.PARTIAL)

    def test_candidate_table_is_the_recorded_evidence(self):
        self.assertEqual({k: v[0] for k, v in V.CANDIDATES["linux"].items()},
                         {"file_write_rate": ("write", "rename", "unlink"), "file_entropy_delta": ("write", "rename"), "unique_file_ext_writes": ("write", "rename"),
                          "entropy_read_rate": ("entropy_read",)})
        self.assertEqual({k: v[0] for k, v in V.CANDIDATES["windows"].items()},
                         {"file_write_rate": ("file_delete", "file_rename"), "file_entropy_delta": ("file_rename", "file_delete"),
                          "unique_file_ext_writes": ("file_rename", "file_delete"), "mmap_exec_rate": ("memory_exec",), "privilege_escalation_ct": ("token_elevate",)})
        for plat in V.CANDIDATES.values():
            for _types, label, note in plat.values():
                self.assertTrue(label and note)

    def test_candidates_are_counted_per_platform(self):
        lin = classify("linux", [ev(0.1, "write", "w", file="/tmp/a"), ev(0.2, "file_rename", "w", file="C:\\a")])
        self.assertEqual(lin["file_write_rate"]["evidence"]["candidates"], {"write": 1})
        win = classify("windows", [ev(0.1, "write", "w", file="/tmp/a"), ev(0.2, "file_rename", "w", file="C:\\a")])
        self.assertEqual(win["file_write_rate"]["evidence"]["candidates"], {"file_rename": 1})

    def test_candidates_are_platform_specific(self):
        self.assertEqual(states("windows", [ev(0.1, "write", "w", file="/tmp/a")])["file_write_rate"], K.UNAVAILABLE)     # a Linux name on Windows is not a candidate
        self.assertEqual(states("linux", [ev(0.1, "file_rename", "w", file="C:\\a")])["file_write_rate"], K.UNAVAILABLE)  # a Windows name on Linux likewise
        self.assertEqual(set(T.V.CANDIDATES), {"linux", "windows"})
        with self.assertRaises(ValueError):
            T.Tally("macos", W.v1_module())

    def test_linux_open_without_flags_cannot_be_a_write(self):
        evs = [ev(0.1 * i, "open", "cat", pid=5, file="/tmp/x%d.docx" % i, flags=0) for i in range(30)]
        rec = classify("linux", evs)
        self.assertEqual(rec["unique_file_ext_writes"]["cls"], K.UNAVAILABLE)
        self.assertTrue(any("flags field is zero" in r for r in rec["unique_file_ext_writes"]["reason"]))

    def test_shadow_name_spelling(self):
        exact = states("linux", [ev(0.1, "exec", "vssadmin", pid=2, file="/x")])
        self.assertEqual(exact["shadow_delete_ct"], K.NONZERO)
        suffix = states("windows", [ev(0.1, "process_exec", "vssadmin.exe", pid=2, file="vssadmin.exe delete")])
        self.assertEqual(suffix["shadow_delete_ct"], K.UNAVAILABLE)      # present under a spelling the extractor cannot match
        both = states("windows", [ev(0.1, "process_exec", "vssadmin.exe", pid=2, file="a"), ev(0.2, "process_exec", "vssadmin", pid=3, file="b")])
        self.assertEqual(both["shadow_delete_ct"], K.NONZERO)

    def test_estimate_is_derived(self):
        s = states("linux", connects(10, 10))
        self.assertEqual(s["network_bytes_out"], K.DERIVED)
        self.assertEqual(s["network_conn_rate"], K.NONZERO)


class Relations(unittest.TestCase):
    NAMES = ["a", "b", "c"]

    def rows(self, n=25, mult=3.0, break_at=None):
        out = []
        for i in range(n):
            a = float(i + 1)
            b = a * mult
            if break_at is not None and i == break_at:
                b += 0.001
            out.append((a, b, 7.0 if i % 2 else 0.0))
        return out

    def test_exact_multiple_found(self):
        r = K.exact_relations(self.rows(), self.NAMES)
        self.assertEqual([(x["a"], x["b"], x["ratio"]) for x in r], [("a", "b", 3.0)])

    def test_one_deviation_breaks_the_relation(self):
        self.assertEqual(K.exact_relations(self.rows(break_at=4), self.NAMES), [])

    def test_support_floor(self):
        self.assertEqual(V.MIN_SUPPORT, 20)             # fixed before the first run
        self.assertEqual(K.exact_relations(self.rows(n=19), self.NAMES), [])
        self.assertEqual(len(K.exact_relations(self.rows(n=20), self.NAMES)), 1)

    def test_tolerance_is_tight(self):
        self.assertEqual(V.RATIO_TOL, 1e-9)
        rows = self.rows()
        a, b, c = rows[7]
        rows[7] = (a, b * (1 + 1e-7), c)                 # a relative deviation of 1e-7 is a real difference
        self.assertEqual(K.exact_relations(rows, self.NAMES), [])
        rows[7] = (a, b * (1 + 1e-11), c)                # floating-point noise is not
        self.assertEqual(len(K.exact_relations(rows, self.NAMES)), 1)

    def test_different_support_is_not_a_relation(self):
        rows = [(float(i + 1), float(i + 1) * 2 if i != 3 else 0.0, 0.0) for i in range(30)]
        self.assertEqual(K.exact_relations(rows, self.NAMES), [])

    def test_primary_unavailable_blocks_the_derived_label(self):
        # Linux file_write_rate holds only LOLBin launches here: it is an exact multiple of lolbin_access_ct, but it is the one with no write input
        rec = classify("linux", X.linux_stream())
        self.assertEqual(rec["file_write_rate"]["cls"], K.UNAVAILABLE)
        self.assertEqual(rec["lolbin_access_ct"]["cls"], K.NONZERO)
        self.assertTrue(any(x["other"] == "lolbin_access_ct" for x in rec["file_write_rate"]["relations"]))
        self.assertTrue(any(x["other"] == "file_write_rate" for x in rec["lolbin_access_ct"]["relations"]))

    def test_exact_relation_marks_the_later_feature_derived(self):
        rec = classify("windows", X.windows_stream())
        self.assertEqual(rec["proc_spawn_rate"]["cls"], K.NONZERO)
        self.assertEqual(rec["proc_spawn_diversity"]["cls"], K.DERIVED)


class FixtureExpectations(unittest.TestCase):
    def test_linux_fixture(self):
        s = states("linux", X.linux_stream())
        want = {"proc_spawn_rate": K.NONZERO, "proc_spawn_diversity": K.NONZERO, "network_conn_rate": K.NONZERO, "network_dst_diversity": K.PARTIAL,
                "network_bytes_out": K.DERIVED, "file_write_rate": K.UNAVAILABLE, "file_entropy_delta": K.UNAVAILABLE, "auth_failure_rate": K.UNAVAILABLE,
                "privilege_escalation_ct": K.NONZERO, "lolbin_access_ct": K.NONZERO, "mmap_exec_rate": K.NONZERO, "mprotect_exec_rate": K.UNAVAILABLE,
                "active_hours_deviation": K.UNAVAILABLE, "session_duration_z": K.UNAVAILABLE, "entropy_read_rate": K.UNAVAILABLE,
                "unique_file_ext_writes": K.UNAVAILABLE, "shadow_delete_ct": K.ZERO}
        self.assertEqual(s, want)

    def test_windows_fixture(self):
        s = states("windows", X.windows_stream())
        for n, c in {"proc_spawn_rate": K.NONZERO, "network_conn_rate": K.NONZERO, "network_bytes_out": K.DERIVED, "file_write_rate": K.PARTIAL,
                     "file_entropy_delta": K.PARTIAL, "unique_file_ext_writes": K.PARTIAL, "lolbin_access_ct": K.PARTIAL, "auth_failure_rate": K.UNAVAILABLE,
                     "privilege_escalation_ct": K.UNAVAILABLE, "mmap_exec_rate": K.UNAVAILABLE, "mprotect_exec_rate": K.UNAVAILABLE,
                     "entropy_read_rate": K.UNAVAILABLE, "shadow_delete_ct": K.UNAVAILABLE}.items():
            self.assertEqual(s[n], c, n)

    def test_the_same_feature_differs_by_platform(self):
        lin, win = states("linux", X.linux_stream()), states("windows", X.windows_stream())
        self.assertEqual((lin["mmap_exec_rate"], win["mmap_exec_rate"]), (K.NONZERO, K.UNAVAILABLE))
        self.assertEqual((lin["privilege_escalation_ct"], win["privilege_escalation_ct"]), (K.NONZERO, K.UNAVAILABLE))

    def test_every_record_has_a_reason_and_evidence(self):
        for plat, f in (("linux", X.linux_stream), ("windows", X.windows_stream)):
            for n, r in classify(plat, f()).items():
                self.assertIn(r["cls"], K.CLASSES, n)
                self.assertTrue(r["reason"] and all(isinstance(x, str) and x for x in r["reason"]), n)
                for k in ("applies", "usable", "coverage", "candidates", "nonzero_windows", "windows"):
                    self.assertIn(k, r["evidence"], n)
                self.assertEqual(r["platform"], plat)

    def test_digest_is_stable_and_sensitive(self):
        a, b = classify("linux", X.linux_stream()), classify("linux", X.linux_stream())
        self.assertEqual(K.digest(a), K.digest(b))
        c = classify("linux", X.linux_stream(31))
        self.assertNotEqual(K.digest(a), K.digest(c))
        json.dumps(K.digest(a))


class ProbesMatchTheLiveExtractor(unittest.TestCase):
    """The probes are a second reading of features.py. On a random stream every count must equal what the live window itself counted."""

    def stream(self, seed, n=3000):
        rnd = random.Random(seed)
        types = ["exec", "process_exec", "connect", "net_connect", "open", "file_write", "auth_failure", "setuid", "setgid", "capset", "ptrace", "mmap_exec", "mprotect",
                 "read", "write", "file_rename", "other"]
        comms = ["vssadmin", "wmic", "bcdedit", "vssadmin.exe", "bash", "python3", "cmd.exe", ""]
        paths = ["/usr/bin/curl", "/bin/bash", "cmd.exe", "C:\\Windows\\System32\\wmic.exe", "/dev/urandom", "/dev/random", "/tmp/a.docx", "/tmp/b.txt", "x y z", "", "/tmp/c.py"]
        out = []
        for i in range(n):
            t = rnd.choice(types)
            e = {"ts": X.T0 + i * 0.01, "type": t, "comm": rnd.choice(comms), "pid": rnd.choice([0, 5, 6]), "ppid": rnd.choice([0, 1, 2]), "flags": rnd.choice([0, 1, 2, 3, 64]),
                 "file": rnd.choice(paths), "daddr": rnd.choice(["", "1.1.1.1:80"])}
            out.append(e)
        return out

    def test_counts_equal_the_live_counters(self):
        v1 = W.v1_module()
        for seed in range(5):
            evs = self.stream(seed)
            w = v1.FeatureWindow(entity_id="e", window_start=0.0, window_sec=15.0)
            t = T.Tally("linux", v1)
            for e in evs:
                w.add_event(e)
                t.observe(e)
            f = t.f
            self.assertEqual(f["proc_spawn_rate"]["usable"], len(w._exec_events))
            self.assertEqual(f["network_conn_rate"]["usable"], len(w._connect_events))      # no coalesced field in this stream: one event, one connect
            self.assertEqual(f["proc_spawn_diversity"]["usable"], sum(1 for e in evs if e["type"] in v1.EXEC_TYPES and e["pid"] and e["ppid"]))
            self.assertEqual(f["auth_failure_rate"]["usable"], w._auth_failures)
            self.assertEqual(f["privilege_escalation_ct"]["usable"], len(w._privilege_events))
            self.assertEqual(f["mmap_exec_rate"]["usable"], w._mmap_exec_ct)
            self.assertEqual(f["mprotect_exec_rate"]["usable"], w._mprotect_exec_ct)
            self.assertEqual(t.shadow["exact"], w._shadow_delete_ct)
            self.assertEqual(len(w._parent_child_pairs), len({(e["ppid"], e["pid"]) for e in evs if e["type"] in v1.EXEC_TYPES and e["pid"] and e["ppid"]}))
            comp = f["file_write_rate"]["comp"]
            writes_ = comp["file_write"] + comp["open_write_flags"] + comp["lolbin_exec_component"] + comp["entropy_open_component"]
            self.assertEqual(writes_, len(w._open_events))
            self.assertEqual(f["entropy_read_rate"]["usable"], sum(1 for e in w._open_events if e.get("_entropy_read")))
            live_lolbin = sum(1 for e in w._exec_events if v1._is_lolbin(e.get("path") or e.get("file") or ""))
            self.assertEqual(f["lolbin_access_ct"]["comp"]["lolbin_match"], live_lolbin)      # every live match is a plain-token match; none is missed

    def test_shared_constants_equal_the_live_file(self):
        v1 = W.v1_module()
        self.assertEqual(set(V.SHADOW_COMMS), {"vssadmin", "wmic", "bcdedit"})
        w = v1.FeatureWindow(entity_id="e", window_start=0.0, window_sec=15.0)
        for c in V.SHADOW_COMMS:
            w.add_event({"type": "exec", "comm": c})
        w.add_event({"type": "exec", "comm": "vssadmin.exe"})
        self.assertEqual(w.compute()["shadow_delete_ct"], 3.0)                       # the three listed names count, the suffixed one does not
        for t in V.PRIV_TYPES:
            w2 = v1.FeatureWindow(entity_id="e", window_start=0.0, window_sec=15.0)
            w2.add_event({"type": t})
            self.assertGreater(w2.compute()["privilege_escalation_ct"], 0, t)
        self.assertEqual(v1.UNAVAILABLE_FEATURES, frozenset({"active_hours_deviation", "session_duration_z"}))
        self.assertEqual(len(v1.BEHAVIORAL_FEATURES), 17)


if __name__ == "__main__":
    unittest.main()
