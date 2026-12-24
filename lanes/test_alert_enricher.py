import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(__file__))
import alert_enricher as A


def alert(pid=7, tactic="Execution", aid="a1", typ="detection"):
    return json.dumps({"alert_id": aid, "type": typ, "pid": pid, "comm": "detection:C14_LOLBIN",
                       "reasons": ["C14_LOLBIN", "LOLBin chain", "confidence:high", "tactic:" + tactic]}).encode()


class Fake:
    def __init__(self, fail=()):
        self.calls, self.fail = [], set(fail)
    def __call__(self, m, p):
        self.calls.append((m, p))
        if any(f in p for f in self.fail):
            raise OSError("down")
        if p.startswith("/predict/"):
            return {"predicted_next": [{"tactic": "Persistence"}], "kill_chain_position": 2, "kill_chain_total_stages": 9}
        if "check-trajectory" in p:
            return {"trajectory_match": True, "conclusion": "match"}
        return {}


class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(); self.dead = self.d + "/dead.jsonl"
    def mk(self, f):
        return A.Enricher(f, self.dead), A.Breaker(threshold=3, cool_s=0.0)
    def h(self, e, b, raw, **k):
        return A.handle(e, b, raw, sleep=lambda s: None, **k)

    def test_predict_and_replay(self):
        f = Fake(); e, b = self.mk(f)
        self.assertEqual(self.h(e, b, alert()), "ok")
        self.assertEqual([c[0] for c in f.calls], ["GET", "POST"])
        self.assertIn("/predict/Execution", f.calls[0][1])
        q = f.calls[1][1]
        self.assertIn("incident_id=incident-pid-7", q); self.assertIn("event_type=execution", q); self.assertIn("pillar=C14_LOLBIN", q)
        self.assertIn("description=LOLBin+chain", q)

    def test_trajectory_check_on_second_alert_for_same_pid(self):
        f = Fake(); e, b = self.mk(f)
        self.h(e, b, alert(aid="a1")); n = len(f.calls)
        self.h(e, b, alert(aid="a2", tactic="Persistence"))
        self.assertTrue(any("check-trajectory" in p and "predicted=Persistence" in p and "observed=Persistence" in p for _, p in f.calls[n:]))

    def test_no_pid_means_no_prediction_cache_and_entity_zero(self):
        f = Fake(); e, b = self.mk(f)
        self.h(e, b, alert(pid=-1, aid="x")); self.h(e, b, alert(pid=-1, aid="y"))
        self.assertFalse(any("check-trajectory" in p for _, p in f.calls))
        self.assertTrue(any("incident-pid-0" in p for _, p in f.calls))

    def test_skips_without_tactic_or_not_detection(self):
        f = Fake(); e, b = self.mk(f)
        self.h(e, b, json.dumps({"type": "detection", "comm": "detection:X", "reasons": ["X"]}).encode())
        self.h(e, b, alert(typ="shed"))
        self.assertEqual(f.calls, []); self.assertEqual(e.stats["skipped"], 2)

    def test_redelivery_is_harmless(self):
        f = Fake(); e, b = self.mk(f)
        self.h(e, b, alert()); n = len(f.calls); self.h(e, b, alert())
        self.assertEqual(len(f.calls), n)

    def test_retry_repeats_only_the_failed_step(self):
        class Flaky(Fake):
            n = 0
            def __call__(s, m, p):
                if "/replay/" in p and s.n < 2:
                    s.n += 1; s.calls.append((m, p)); raise OSError("x")
                return Fake.__call__(s, m, p)
        f = Flaky(); e, b = A.Enricher(f, self.dead), A.Breaker(threshold=99)
        self.assertEqual(self.h(e, b, alert()), "ok")
        self.assertEqual(sum(1 for _, p in f.calls if p.startswith("/predict/")), 1)
        self.assertEqual(sum(1 for _, p in f.calls if "/replay/" in p), 3)
        self.assertFalse(os.path.exists(self.dead))

    def test_persistent_failure_is_dead_lettered_not_lost(self):
        f = Fake(fail=("/replay/",)); e, b = A.Enricher(f, self.dead), A.Breaker(threshold=99)
        self.assertEqual(self.h(e, b, alert()), "dead")
        rec = json.loads(open(self.dead).read().splitlines()[0])
        self.assertEqual(rec["alert"]["alert_id"], "a1"); self.assertIn("replay", rec["reason"])

    def test_unreadable_message_is_dead_lettered(self):
        f = Fake(); e, b = self.mk(f)
        self.assertEqual(self.h(e, b, b"not json"), "dead"); self.assertEqual(f.calls, [])

    def test_breaker_opens_and_waits(self):
        t = [0.0]; b = A.Breaker(threshold=2, cool_s=30, clock=lambda: t[0])
        b.fail(); self.assertFalse(b.is_open()); b.fail(); self.assertTrue(b.is_open())
        t[0] = 31; self.assertFalse(b.is_open())
        b.fail(); b.ok(); b.fail(); self.assertFalse(b.is_open())

    def test_dead_letter_is_bounded(self):
        e = A.Enricher(Fake(), self.dead, dead_cap=100)
        for i in range(10): e.dead_letter({"i": i, "pad": "x" * 50}, "r")
        self.assertGreater(e.stats["dead_dropped"], 0); self.assertLess(os.path.getsize(self.dead), 400)


class Lost(unittest.TestCase):
    def test_an_alert_that_cannot_be_stored_is_reported_lost_not_dead(self):
        d = tempfile.mkdtemp(); os.mkdir(d + "/dead.jsonl")  # a directory: the file cannot be opened for append, even as root
        e = A.Enricher(Fake(fail=("/replay/",)), d + "/dead.jsonl"); b = A.Breaker(threshold=99)
        self.assertEqual(A.handle(e, b, alert(), sleep=lambda s: None), "lost")
        self.assertEqual(A.handle(e, b, b"not json", sleep=lambda s: None), "lost")
        self.assertEqual(e.stats["dead_dropped"], 2)

    def test_a_full_dead_letter_file_is_lost_not_dead(self):
        d = tempfile.mkdtemp()
        e = A.Enricher(Fake(), d + "/dead.jsonl", dead_cap=10)
        self.assertTrue(e.dead_letter({"i": 1, "pad": "x" * 50}, "r"))
        self.assertFalse(e.dead_letter({"i": 2}, "r"))

    def test_redrive_never_loses_an_alert_that_cannot_be_stored_again(self):
        d = tempfile.mkdtemp(); dead = d + "/dead.jsonl"
        e = A.Enricher(Fake(fail=("/replay/",)), dead); b = A.Breaker(threshold=99)
        A.handle(e, b, alert(aid="q1"), sleep=lambda s: None)
        # enrichment still fails, and the dead-letter file cannot be written again: the alert must stay on disk in .redriving
        e2 = A.Enricher(Fake(fail=("/replay/",)), dead)
        e2.dead_letter = lambda raw, reason: False  # the disk is gone
        A.redrive(e2, A.Breaker(threshold=99), dead, sleep=lambda s: None)
        self.assertIn("q1", open(dead + ".redriving").read())
        # a later redrive with a healthy system picks the leftover up first and finishes it
        e3 = A.Enricher(Fake(), dead)
        self.assertEqual(A.redrive(e3, A.Breaker(), dead, sleep=lambda s: None), (1, 0))
        self.assertFalse(os.path.exists(dead + ".redriving"))


class R(unittest.TestCase):
    def test_redrive_keeps_only_what_still_fails(self):
        d = tempfile.mkdtemp(); dead = d + "/dead.jsonl"
        e = A.Enricher(Fake(fail=("/replay/",)), dead); b = A.Breaker(threshold=99)
        A.handle(e, b, alert(aid="p1"), sleep=lambda s: None); A.handle(e, b, alert(aid="p2", pid=9), sleep=lambda s: None)
        self.assertEqual(len(open(dead).read().splitlines()), 2)
        e2 = A.Enricher(Fake(), dead)
        self.assertEqual(A.redrive(e2, A.Breaker(), dead, sleep=lambda s: None), (2, 0))
        self.assertFalse(os.path.exists(dead)); self.assertFalse(os.path.exists(dead + ".redriving"))
        e3 = A.Enricher(Fake(fail=("/replay/",)), d + "/d2.jsonl"); A.handle(e3, A.Breaker(threshold=99), alert(aid="p3"), sleep=lambda s: None)
        e4 = A.Enricher(Fake(fail=("/replay/",)), d + "/d2.jsonl")
        self.assertEqual(A.redrive(e4, A.Breaker(threshold=99), d + "/d2.jsonl", sleep=lambda s: None), (0, 1))
        self.assertEqual(len(open(d + "/d2.jsonl").read().splitlines()), 1)


class H(unittest.TestCase):
    def test_internal_auth_header_is_sent(self):
        seen = {}
        class R:
            def read(self): return b"{}"
            def __enter__(s): return s
            def __exit__(s, *a): pass
        orig = A.urllib.request.urlopen
        A.urllib.request.urlopen = lambda req, timeout=None: (seen.update(h=dict(req.header_items()), m=req.get_method()), R())[1]
        try:
            A._http("POST", "http://x/replay/record", "s3cret")
        finally:
            A.urllib.request.urlopen = orig
        self.assertEqual(seen["h"].get("X-internal-auth"), "s3cret"); self.assertEqual(seen["m"], "POST")


if __name__ == "__main__":
    unittest.main()
