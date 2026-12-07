"""Cross-worker audit: workers publish per-entity maxima, the audit judges the union, one alert per minute bucket (stdlib only)."""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cross_entity as ce


class FakeStore:
    def __init__(self, shared, iid):
        self.shared, self.iid = shared, iid
        self.fail_read = self.fail_claim = False

    def put(self, scores):
        self.shared["rows"][self.iid] = {"payload": {"s": dict(scores)}, "age_s": 1.0}

    def read(self):
        if self.fail_read:
            raise RuntimeError("db down")
        return {k: dict(v) for k, v in self.shared["rows"].items()}

    def claim(self, bucket):
        if self.fail_claim:
            raise RuntimeError("db down")
        if bucket in self.shared["claims"]:
            return False
        self.shared["claims"].add(bucket)
        return True


def make(store=None, hot=()):
    a = ce.CrossEntityAuditor()
    fired = []
    a.set_alert_callback(fired.append)
    if store is not None:
        a.set_store(store)
    for e in hot:
        a.record(e, 0.9)
    return a, fired


def shared():
    return {"rows": {}, "claims": set()}


class T(unittest.TestCase):
    def test_no_store_behaves_as_before(self):
        a, fired = make(hot=("e1", "e2", "e3"))
        self.assertIsNotNone(a.audit())
        self.assertEqual(len(fired), 1)

    def test_two_workers_alone_see_nothing_together_they_alert_once(self):
        sh = shared()
        a, fa = make(FakeStore(sh, "a"), ("e1", "e2"))
        b, fb = make(FakeStore(sh, "b"), ("e3", "e4"))
        self.assertIsNone(make(hot=("e1", "e2"))[0].audit())
        a.flush_shared(); b.flush_shared()
        r = a.audit()
        self.assertIsNotNone(r)
        self.assertEqual((r["spiking"], r["total"]), (4, 4))
        self.assertIsNotNone(b.audit())
        self.assertEqual((len(fa), len(fb)), (1, 0))

    def test_stale_rows_are_ignored(self):
        sh = shared()
        a, fa = make(FakeStore(sh, "a"), ("e1", "e2"))
        sh["rows"]["b"] = {"payload": {"s": {"e3": 0.9, "e4": 0.9}}, "age_s": 100.0}
        self.assertIsNone(a.audit())
        self.assertEqual(len(fa), 0)

    def test_read_failure_falls_back_to_local_and_still_alerts(self):
        st = FakeStore(shared(), "a"); st.fail_read = True
        a, fa = make(st, ("e1", "e2", "e3"))
        self.assertIsNotNone(a.audit())
        self.assertEqual(len(fa), 1)

    def test_claim_failure_publishes_anyway(self):
        sh = shared()
        st = FakeStore(sh, "a"); st.fail_claim = True
        a, fa = make(st, ("e1", "e2", "e3"))
        self.assertIsNotNone(a.audit())
        self.assertEqual(len(fa), 1)

    def test_calm_entities_dilute_the_fraction(self):
        sh = shared()
        a, fa = make(FakeStore(sh, "a"), ("e1", "e2", "e3"))
        sh["rows"]["b"] = {"payload": {"s": {"q1": 0.1, "q2": 0.1, "q3": 0.1, "q4": 0.1}}, "age_s": 1.0}
        self.assertIsNone(a.audit())
        self.assertEqual(len(fa), 0)


if __name__ == "__main__":
    unittest.main()
