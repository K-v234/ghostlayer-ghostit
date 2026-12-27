"""Review log: opt-in, bounded, never raises, and each line is a versioned feature record that carries identity and the alert flag."""
import json, os, sys, tempfile, unittest
HERE = os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0, HERE)
import review_log as RL  # noqa: E402
import feature_record as FR  # noqa: E402

FV = {n: float(i) for i, n in enumerate(FR.NAMES)}
T0 = 1_800_000_000.0

class Log(unittest.TestCase):
    def load(self):
        rows, bad = [], 0
        for line in open(self.p):
            try:
                d = json.loads(line); rows.append({"alerted": d["alerted"], "rec": FR.import_record(d)})
            except Exception:
                bad += 1
        return rows, {"bad": bad}
    def setUp(self):
        self.p = tempfile.mktemp(); os.environ["GHOST_REVIEW_LOG"] = self.p
    def tearDown(self):
        os.environ.pop("GHOST_REVIEW_LOG", None)
        for q in (self.p, self.p + ".1"):
            if os.path.exists(q): os.remove(q)
    def write(self, **kw):
        RL.log_window("t1:m1:python3:0", FV, kw.get("score", 0.9), kw.get("alerted", True), "t1", kw.get("machine", "m1"), ts=kw.get("ts", T0))

    def test_off_by_default_and_never_raises(self):
        os.environ.pop("GHOST_REVIEW_LOG")
        RL.log_window("e", FV, 1, True); self.assertFalse(os.path.exists(self.p))
        os.environ["GHOST_REVIEW_LOG"] = "/nonexistent-dir/x.log"; RL.log_window("e", FV, 1, True)

    def test_a_logged_window_reads_back_with_identity_and_alert_flag(self):
        self.write(); self.write(alerted=False, ts=T0 + 20)
        ws, st = self.load()
        self.assertEqual((len(ws), st["bad"]), (2, 0))
        self.assertEqual((ws[0]["alerted"], ws[1]["alerted"]), (True, False))
        r = ws[0]["rec"]; self.assertEqual((r.tenant_id, r.machine_id, r.entity), ("t1", "m1", "t1:m1:python3:0"))

    def test_the_log_is_bounded(self):
        os.environ["GHOST_REVIEW_LOG_MAX_MB"] = "0.0001"
        try:
            for i in range(20): self.write(ts=T0 + i)
        finally: os.environ.pop("GHOST_REVIEW_LOG_MAX_MB")
        self.assertTrue(os.path.exists(self.p + ".1"))


if __name__ == "__main__":
    unittest.main()
