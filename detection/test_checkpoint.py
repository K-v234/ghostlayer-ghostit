"""Tests for detection/checkpoint.py (checkpointed detector state).
  python -m unittest detection.test_checkpoint -v        (from the repo root; inside the container: cd /app)
Uses an in-memory store; the PostgreSQL store is covered by db/test_detector_state.py."""
import copy
import math
import os
import sys
import types
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from detection import checkpoint as ck                                          # noqa: E402
from detection.chain_tracker import AttackChain, ChainEvent, ChainTracker, CHAIN_TIMEOUT   # noqa: E402
from detection.mitre import KillChainStage                                      # noqa: E402
from detection.ransomware.ema_detector import RansomwareEMADetector             # noqa: E402

NOW = 1_800_000_000.0


class FakeStore:
    def __init__(self):
        self.rows, self.writes, self.fail = {}, 0, False
        self.age = 5.0

    def save_many(self, items):
        if self.fail:
            raise RuntimeError("db down")
        self.writes += 1
        for name, version, payload in items:
            self.rows[name] = {"version": version, "payload": copy.deepcopy(payload), "age_s": self.age}
        return len(list(items))

    def load_all(self):
        if self.fail:
            raise RuntimeError("db down")
        rows = copy.deepcopy(self.rows)
        for r in rows.values():
            r["age_s"] = self.age
        return rows


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


def engine():
    return types.SimpleNamespace(_ransomware=RansomwareEMADetector(), chain_tracker=ChainTracker(),
                                 _pid_comm_cache={}, _t1110_failures={}, _PID_CACHE_MAX=5000)


def chain(cid, last_ts, stage=KillChainStage.EXECUTION):
    ev = ChainEvent("R1", "Rule one", "Execution", "T1059", stage, last_ts, 80)
    return AttackChain(chain_id=cid, started_at=last_ts - 10, events=[ev])


def filled():
    e = engine()
    for i, f in enumerate(e._ransomware.trackers):
        t = e._ransomware.trackers[f]
        t.ema, t.var, t.n = 1.5 + i, 0.25 * (i + 1), 10 + i
    e.chain_tracker.chains["aaaa"] = chain("aaaa", NOW - 30, KillChainStage.COMMAND_CONTROL)
    e._pid_comm_cache.update({("t", "m", "b", 30): "bash", ("t", "m", "b", 10): "sshd", ("t", "m", "b", 20): "python3"})
    e._t1110_failures[("t", "m", "10.0.0.9")] = [NOW - 5, NOW - 3]
    return e


def make(e, store=None, clk=None):
    store = store or FakeStore()
    clk = clk or Clock()
    return ck.Checkpointer(e, store=store, interval=30, backoff=60, clock=lambda: NOW, mono=clk), store, clk


class RoundTrip(unittest.TestCase):
    def test_everything_survives_a_restart(self):
        a = filled()
        c, store, _ = make(a)
        self.assertEqual(c.save(), 4)
        b = engine()
        res = make(b, store)[0].load()
        self.assertEqual(res, {"ransomware": len(a._ransomware.trackers), "chains": 1, "pid_comm": 3, "t1110": 1, "c9": "none", "fanout": "none"})
        for f, t in a._ransomware.trackers.items():
            u = b._ransomware.trackers[f]
            self.assertEqual((u.ema, u.var, u.n), (t.ema, t.var, t.n))
        ch = b.chain_tracker.chains["aaaa"]
        self.assertEqual(ch.events[0].stage, KillChainStage.COMMAND_CONTROL)
        self.assertIsInstance(ch.events[0].stage, KillChainStage)
        self.assertEqual(list(b._pid_comm_cache.items()), [(("t", "m", "b", 30), "bash"), (("t", "m", "b", 10), "sshd"), (("t", "m", "b", 20), "python3")])
        self.assertEqual(b._t1110_failures, {("t", "m", "10.0.0.9"): [NOW - 5, NOW - 3]})

    def test_untouched_trackers_are_not_saved(self):
        e = engine()
        e._ransomware.trackers["file_write_rate"].ema = 2.0
        e._ransomware.trackers["file_write_rate"].n = 3
        c, store, _ = make(e)
        c.save()
        self.assertEqual(list(store.rows["ransomware"]["payload"]), ["file_write_rate"])


class Staleness(unittest.TestCase):
    def test_old_chains_dropped_fresh_kept(self):
        a = engine()
        a.chain_tracker.chains["old"] = chain("old", NOW - 2 * CHAIN_TIMEOUT - 10)
        a.chain_tracker.chains["new"] = chain("new", NOW - 60)
        c, store, _ = make(a)
        c.save()
        b = engine()
        make(b, store)[0].load()
        self.assertEqual(list(b.chain_tracker.chains), ["new"])

    def test_pid_cache_and_failures_expire_but_baseline_does_not(self):
        a = filled()
        c, store, _ = make(a)
        c.save()
        store.age = ck.PID_MAX_AGE + 1
        b = engine()
        make(b, store)[0].load()
        self.assertEqual(b._pid_comm_cache, {})
        self.assertEqual(b._ransomware.trackers["file_write_rate"].n, a._ransomware.trackers["file_write_rate"].n)
        store.age = ck.FAIL_MAX_AGE + 1
        b2 = engine()
        make(b2, store)[0].load()
        self.assertEqual(b2._t1110_failures, {})

    def test_pid_cache_capped_keeping_newest(self):
        a = engine()
        for i in range(50):
            a._pid_comm_cache[i] = "p%d" % i
        c, store, _ = make(a)
        c.save()
        b = engine()
        b._PID_CACHE_MAX = 10
        make(b, store)[0].load()
        self.assertEqual(list(b._pid_comm_cache), [("", "", "", n) for n in range(40, 50)])


class Saving(unittest.TestCase):
    def test_unchanged_state_is_not_rewritten(self):
        e = filled()
        c, store, _ = make(e)
        self.assertEqual(c.save(), 4)
        self.assertEqual(c.save(), 0)
        self.assertEqual(store.writes, 1)
        e._ransomware.trackers["file_write_rate"].n += 1
        self.assertEqual(c.save(), 1)

    def test_empty_state_never_overwrites_a_checkpoint(self):
        a = filled()
        c, store, _ = make(a)
        c.save()
        before = copy.deepcopy(store.rows)
        make(engine(), store)[0].save()          # a freshly started engine that failed to load
        self.assertEqual(store.rows, before)

    def test_interval_is_respected(self):
        e = filled()
        c, store, clk = make(e)
        clk.t = 10
        c.maybe_save()
        self.assertEqual(store.writes, 0)
        clk.t = 31
        c.maybe_save()
        self.assertEqual(store.writes, 1)


class Failure(unittest.TestCase):
    def test_store_failure_never_raises_and_backs_off(self):
        e = filled()
        c, store, clk = make(e)
        store.fail = True
        self.assertEqual(c.save(), 0)
        self.assertEqual(c.stats["errors"], 1)
        clk.t = 10
        self.assertEqual(c.save(), 0)              # inside the backoff: not even tried
        self.assertEqual(c.stats["errors"], 1)
        store.fail = False
        clk.t = 70
        self.assertEqual(c.save(), 4)              # recovered; the failed save left no false 'saved' marker

    def test_force_save_ignores_backoff(self):
        e = filled()
        c, store, clk = make(e)
        store.fail = True
        c.save()
        store.fail = False
        clk.t = 5
        self.assertEqual(c.save(force=True), 4)

    def test_load_failure_never_raises(self):
        c, store, _ = make(engine())
        store.fail = True
        self.assertIn("error", c.load())

    def test_dump_failure_skips_that_component_only(self):
        e = filled()
        e._t1110_failures = None
        c, store, _ = make(e)
        self.assertEqual(c.save(), 3)


class BadData(unittest.TestCase):
    def test_wrong_version_is_ignored(self):
        a = filled()
        c, store, _ = make(a)
        c.save()
        store.rows["ransomware"]["version"] = 99
        b = engine()
        res = make(b, store)[0].load()
        self.assertIn("ignored", res["ransomware"])
        self.assertEqual(b._ransomware.trackers["file_write_rate"].n, 0)

    def test_garbage_payloads_do_not_crash_and_good_parts_still_load(self):
        store = FakeStore()
        store.rows = {
            "ransomware": {"version": 1, "age_s": 1, "payload": {
                "file_write_rate": {"ema": 2.0, "var": 0.5, "n": 4},
                "mbr_write_ct": {"ema": "x", "var": 0.1, "n": 1},
                "shadow_delete_ct": {"ema": 1.0, "var": -3, "n": 2},
                "nonexistent": {"ema": 1.0, "var": 1.0, "n": 1},
                "file_entropy_delta": "oops"}},
            "chains": {"version": 1, "age_s": 1, "payload": [
                {"chain_id": "x"}, {"chain_id": "y", "started_at": NOW, "events": [
                    {"rule_id": "R", "title": "t", "tactic": "a", "technique": "b", "stage": 99,
                     "timestamp": NOW, "confidence": 1}]},
                chain_dict_ok("ok", NOW - 5)]},
            "pid_comm": {"version": 1, "age_s": 1, "payload": [[1, "a"], ["b", 2], [3], "zz", [4, "d"]]},
            "t1110": {"version": 1, "age_s": 1, "payload": {"1.1.1.1": [1.0, float("nan"), "x", 3.0], "2.2.2.2": "no"}},
        }
        b = engine()
        res = make(b, store)[0].load()
        self.assertEqual(res["ransomware"], 1)
        self.assertEqual(list(b.chain_tracker.chains), ["ok"])
        self.assertEqual(b._pid_comm_cache, {("", "", "", 1): "a", ("", "", "", 4): "d"})   # old format loads with no owner
        self.assertEqual(b._t1110_failures, {("", "", "1.1.1.1"): [1.0, 3.0]})
        self.assertFalse(any(math.isnan(v) for v in b._t1110_failures[("", "", "1.1.1.1")]))


def chain_dict_ok(cid, ts):
    return {"chain_id": cid, "started_at": ts - 1, "events": [
        {"rule_id": "R", "title": "t", "tactic": "Execution", "technique": "T1059", "stage": 3,
         "timestamp": ts, "confidence": 70}]}


@unittest.skipUnless(os.environ.get("GHOST_PG_DSN", "").endswith("_test"), "needs GHOST_PG_DSN pointing at a *_test database")
class RealStore(unittest.TestCase):
    def test_roundtrip_through_postgresql(self):
        sys.path.insert(0, os.path.join(ROOT, "db"))
        import ghostit_db
        import detector_state
        ghostit_db.migrate(os.environ["GHOST_PG_DSN"])
        a = filled()
        c = ck.Checkpointer(a, store=detector_state, interval=0, clock=lambda: NOW)
        self.assertEqual(c.save(), 4)
        b = engine()
        res = ck.Checkpointer(b, store=detector_state, clock=lambda: NOW).load()
        self.assertEqual(res["pid_comm"], 3)
        self.assertEqual(list(b._pid_comm_cache), [("t", "m", "b", 30), ("t", "m", "b", 10), ("t", "m", "b", 20)])
        self.assertEqual(res["chains"], 1)
        if ghostit_db._pool is not None:
            ghostit_db._pool.close()


if __name__ == "__main__":
    unittest.main()
