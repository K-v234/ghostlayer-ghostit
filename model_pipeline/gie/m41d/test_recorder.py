import math
import unittest

from model_pipeline.gie import candidates as CAND
from model_pipeline.gie import research_cache as RC
from model_pipeline.gie import research_eval as RE
from model_pipeline.gie.m41d import recorder as RECD
from model_pipeline.gie.test_gie_research_eval import Base


class Stub:
    """A forest that returns a fixed score per entity, so the blend path is exercised without the ONNX runtime."""
    def entity_scores(self, w):
        return {e: (0.9 if e.startswith("agent") else 0.0) for e in w["v1"]}


def live(forest, mode):
    lr = CAND.LiveReplay.__new__(CAND.LiveReplay)
    lr.mode, lr.forest, lr.B = mode, forest, CAND._live_baseline_module()

    class Quiet(lr.B.EntityBaseline):
        def _save(self):
            pass

        def _load(self):
            pass
    lr.Quiet, lr.bl = Quiet, {}
    return lr


def same(a, b):
    return (isinstance(a, float) and math.isnan(a) and isinstance(b, float) and math.isnan(b)) or a == b


class Equality(Base):
    def check(self, forest, mode):
        self.build_both()
        _, bw = RC.load(self.bc)
        _, ew = RC.load(self.ec)
        lr, rec = live(forest, mode), RECD.Recorder(forest)
        allw = sorted(bw, key=lambda w: w["ws"]) + sorted(ew, key=lambda w: w["ws"])
        for w in allw:                                                  # the same stream, in the same order, window by window
            self.assertTrue(same(lr._step(w), rec.step(w, True)["live_final"]), w["ws"])
        return rec, allw

    def test_recorder_final_equals_live_replay_without_forest(self):
        rec, allw = self.check(None, "ewma")
        self.assertEqual(len(rec.win), len(allw))

    def test_recorder_final_equals_live_replay_with_blend(self):
        rec, allw = self.check(Stub(), "blend")
        self.assertTrue(any(r["iso"] > 0 for w in allw for r in rec.detail.get(id(w), [])))       # the blend branch really ran

    def test_baseline_state_after_the_stream_is_the_same_as_live(self):
        rec, _ = self.check(None, "ewma")
        lr, _r = live(None, "ewma"), None
        _, bw = RC.load(self.bc)
        _, ew = RC.load(self.ec)
        for w in sorted(bw, key=lambda w: w["ws"]) + sorted(ew, key=lambda w: w["ws"]):
            lr._step(w)
        for e, b in lr.bl.items():
            for f, t in b.trackers.items():
                u = rec.bl[e].trackers[f]
                self.assertEqual((t.ema, t.var, t.n), (u.ema, u.var, u.n))

    def test_detail_rows_agree_with_the_real_scorers(self):
        rec, allw = self.check(None, "ewma")
        w = next(w for w in allw if rec.detail.get(id(w)))
        for r in rec.detail[id(w)]:
            a = [min(z / 3.0, 1.0) for z, wm in zip(r["z"], r["warm"]) if wm]
            self.assertAlmostEqual(sum(a) / max(len(a), 1), r["entity_s"])
            self.assertAlmostEqual(sum(r["pop_violation"]) / 17.0, r["pop_s"])

    def test_windows_scoring_at_or_above_the_live_alert_are_not_learned(self):
        class Hot:
            def entity_scores(self, w):
                return {e: 5.0 for e in w["v1"]}            # final >= 0.65 for every window: the live gate must refuse to learn them
        rec, _ = self.check(Hot(), "blend")
        self.assertTrue(all(t.n == 0 for b in rec.bl.values() for t in b.trackers.values()))

    def test_view_is_scored_through_the_shared_evaluate_path(self):
        self.build_both()
        _, bw = RC.load(self.bc)
        _, ew = RC.load(self.ec)
        rec = RECD.Recorder(None)
        res = RE.evaluate(RECD.View(rec, "masked"), bw, ew, (20.0,), "blocks", boot=0)
        self.assertEqual(res["windows"]["eval_attack"] > 0, True)
        s = rec.scores("masked", ew)
        self.assertEqual(len(s), len(ew))


if __name__ == "__main__":
    unittest.main()
