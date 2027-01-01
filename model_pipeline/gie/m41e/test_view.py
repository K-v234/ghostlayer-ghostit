import copy
import hashlib
import os
import random
import unittest

from model_pipeline.gie.m41e import fixtures as X
from model_pipeline.gie.m41e import frozen as FZ
from model_pipeline.gie.m41e import view as W

WINDOW = 15.0


def reference_vectors(events, v1):
    """An independent re-implementation of the window rules, written here from the research cache's description and using only the live extractor."""
    out, t0, cur, win = [], None, None, {}

    def close(i):
        for key, w in win.items():
            out.append((t0 + i * WINDOW, key, w.to_vector()))
    for e in events:
        if t0 is None:
            t0 = e["ts"]
        i = int((e["ts"] - t0) // WINDOW)
        if cur is not None and i < cur:
            continue
        if cur is None or i != cur:
            if cur is not None:
                close(cur)
            cur, win = i, {}
        key = "%s:%s" % (e.get("comm") or "unknown", e.get("uid") or 0)
        w = win.get(key)
        if w is None:
            w = win[key] = v1.FeatureWindow(entity_id=key, window_start=t0 + i * WINDOW, window_sec=WINDOW)
        w.add_event(e if e.get("type") else dict(e, type=e.get("event_type")))
    if cur is not None:
        close(cur)
    return out


def view_vectors(platform, events):
    v = W.PlatformView(platform, keep_vectors=True)
    for e in events:
        v.feed(e)
    v.finish()
    return v


def random_stream(seed, n=4000):
    rnd = random.Random(seed)
    types = ["exec", "process_exec", "connect", "net_connect", "open", "file_write", "auth_failure", "setuid", "setgid", "capset", "ptrace", "mmap_exec", "mprotect", "read",
             "write", "entropy_read", "rename", "unlink", "file_rename", "file_delete", "memory_exec", "other"]
    out = []
    t = 0.0
    for i in range(n):
        t += rnd.choice([0.0, 0.01, 0.5, 4.0, 20.0]) if rnd.random() < 0.05 else 0.02
        e = {"ts": X.T0 + t, "type": rnd.choice(types), "comm": rnd.choice(["bash", "python3", "vssadmin", "cmd.exe", "curl", ""]), "uid": rnd.choice([0, 1000]),
             "pid": rnd.randint(0, 9), "ppid": rnd.randint(0, 3), "flags": rnd.choice([0, 1, 2, 3, 64]), "file": rnd.choice(["/usr/bin/curl", "cmd.exe", "/dev/urandom", "/tmp/a.docx", "x y", ""]),
             "daddr": rnd.choice(["", "9.9.9.9:80"]), "coalesced": rnd.choice([None, 1, 3, "4", "x", 20000])}
        if rnd.random() < 0.1:
            e.pop("type")
            e["event_type"] = rnd.choice(types)
        out.append(e)
    return out


class EquivalenceWithV1(unittest.TestCase):
    """The original 17-feature outputs must be unchanged for identical inputs."""

    def check(self, platform, events):
        v1 = W.v1_module()
        ref = reference_vectors(events, v1)
        got = view_vectors(platform, events).vectors
        self.assertEqual(len(ref), len(got))
        for a, b in zip(ref, got):
            self.assertEqual(a, b)         # window start, entity key and all 17 floats, exactly

    def test_fixtures(self):
        self.check("linux", X.linux_stream())
        self.check("windows", X.windows_stream())

    def test_random_streams_on_both_platforms(self):
        for seed in range(6):
            evs = random_stream(seed)
            self.check("linux", evs)
            self.check("windows", evs)

    def test_the_extractor_is_the_live_file(self):
        v1 = W.v1_module()
        self.assertEqual(os.path.realpath(v1.__file__), os.path.realpath(os.path.join(FZ.ROOT, "detection", "behavioral", "features.py")))
        want = FZ.FROZEN["detection/behavioral/features.py"]
        self.assertEqual(hashlib.sha256(open(v1.__file__, "rb").read()).hexdigest(), want)
        self.assertEqual(len(v1.BEHAVIORAL_FEATURES), 17)

    def test_vector_order_and_length(self):
        v = view_vectors("linux", X.linux_stream())
        self.assertTrue(v.vectors)
        for _t, _k, vec in v.vectors:
            self.assertEqual(len(vec), 17)
        self.assertEqual(v.names, list(W.v1_module().BEHAVIORAL_FEATURES))

    def test_events_are_not_modified(self):
        for evs in (X.linux_stream(), X.windows_stream(), random_stream(1, 800)):
            before = copy.deepcopy(evs)
            view_vectors("linux", evs)
            view_vectors("windows", evs)
            self.assertEqual(evs, before)

    def test_agent_only_event_names_do_not_change_the_vector(self):
        """Events under names the extractor ignores (and with a neutral program name) must leave every vector exactly as it was without them."""
        ext = {"write", "rename", "unlink", "entropy_read", "read"}
        full = X.linux_stream()
        slim = [e for e in full if e["type"] not in ext]
        a = {(t, k): v for t, k, v in view_vectors("linux", full).vectors}
        b = {(t, k): v for t, k, v in view_vectors("linux", slim).vectors}
        for key, vec in a.items():
            if key in b:
                self.assertEqual(vec, b[key])
            else:
                self.assertTrue(all(x == 0 for x in vec), key)       # an entity that only sent ignored events has an all-zero vector

    def test_masking_does_not_touch_the_vector(self):
        from model_pipeline.gie.m41e import classify as K
        v2 = W.PlatformView("windows", keep_vectors=True)
        for e in X.windows_stream():
            v2.feed(e)
        rec = v2.finish()
        before = copy.deepcopy(v2.vectors)
        for _t, _k, vec in v2.vectors:
            K.masked_vector(rec, vec)
        self.assertEqual(v2.vectors, before)


class WindowRules(unittest.TestCase):
    def test_out_of_order_events_are_skipped_and_counted(self):
        v = W.PlatformView("linux")
        v.feed(X.ev(0.0, "exec", "a", pid=1, ppid=1, file="/bin/ls"))
        v.feed(X.ev(20.0, "exec", "a", pid=2, ppid=1, file="/bin/ls"))
        v.feed(X.ev(1.0, "exec", "a", pid=3, ppid=1, file="/bin/ls"))
        v.finish()
        self.assertEqual(v.skipped_out_of_order, 1)
        self.assertEqual(v.tally.n, 2)

    def test_one_window_per_entity_and_interval(self):
        v = W.PlatformView("linux", keep_vectors=True)
        for e in (X.ev(0, "exec", "a", pid=1, ppid=1, file="/bin/ls"), X.ev(1, "exec", "b", pid=2, ppid=1, file="/bin/ls"), X.ev(16, "exec", "a", pid=3, ppid=1, file="/bin/ls")):
            v.feed(e)
        v.finish()
        self.assertEqual(sorted((k) for _t, k, _v in v.vectors), ["a:0", "a:0", "b:0"])
        self.assertEqual(v.windows, 3)

    def test_event_type_fallback_field(self):
        v = W.PlatformView("linux", keep_vectors=True)
        e = {"ts": X.T0, "event_type": "exec", "comm": "a", "pid": 1, "ppid": 1, "file": "/usr/bin/python3"}
        v.feed(e)
        v.finish()
        self.assertGreater(v.vectors[0][2][9], 0)             # lolbin_access_ct
        self.assertNotIn("type", e)                            # the caller's event is untouched

    def test_two_platforms_do_not_share_state(self):
        a, b = W.PlatformView("linux"), W.PlatformView("windows")
        for e in X.linux_stream():
            a.feed(e)
        for e in X.windows_stream():
            b.feed(e)
        ra, rb = a.finish(), b.finish()
        self.assertNotEqual({n: r["cls"] for n, r in ra.items()}, {n: r["cls"] for n, r in rb.items()})
        self.assertEqual(a.tally.platform, "linux")
        self.assertEqual(b.tally.platform, "windows")


if __name__ == "__main__":
    unittest.main()
