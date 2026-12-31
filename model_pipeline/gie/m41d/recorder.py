"""Feature-level recorder. It drives the REAL EntityBaseline exactly as research LiveReplay does (candidates.py, E0b): per entity, score first, learn only if the live
final score is below 0.65, same window order, same default archetype. It additionally records per-feature z, availability and population violations, and the
three frozen candidate aggregates. Observation only: the scoring and learning calls are the real ones with the same arguments; the recorder's final score must equal
LiveReplay's exactly (checked by the tests and again by the runner)."""
from __future__ import annotations

import math
from collections import defaultdict

from model_pipeline.gie import candidates as CAND
from model_pipeline.gie import research_eval as RE

from . import aggregators as AG

LIVE_ALERT = CAND.LIVE_ALERT
SCORES = ("live_entity", "live_population", "live_final", "masked", "max_z", "top3")


def _fv(names, vec):
    """Same reading as LiveReplay: an unobserved (NaN/None) cell becomes 0.0 FOR THE LIVE SCORE ONLY; the observed flag keeps the truth for the candidates."""
    fv, obs = {}, []
    for n, x in zip(names, vec):
        miss = x is None or (isinstance(x, float) and math.isnan(x))
        fv[n] = 0.0 if miss else x
        obs.append(not miss)
    return fv, obs


class Recorder(RE.Candidate):
    name = "m41d_recorder"

    def __init__(self, forest=None):
        self.forest = forest
        self.B = CAND._live_baseline_module()

        class Quiet(self.B.EntityBaseline):          # real scoring and learning code; nothing is read from or written to disk
            def _save(self):
                pass

            def _load(self):
                pass
        self.Quiet = Quiet
        self.bl = {}
        self.names = list(self.B.BEHAVIORAL_FEATURES)
        self.win = {}              # id(window) -> {score name: value or nan}
        self.detail = {}           # id(window) -> list of entity rows (eval windows only, kept when keep_detail)
        self.streamed_baseline = False
        self.keep_detail = False
        self.fit_ids = None
        self.new_entity_rows = defaultdict(lambda: [0, 0])      # id(window) -> [new entities, entities]

    def describe(self):
        return {"name": self.name, "replays": "real EntityBaseline, learn only below %.2f (as LiveReplay)" % LIVE_ALERT, "forest": bool(self.forest)}

    def _pop_violations(self, b, fv):
        base = self.B.POPULATION_BASELINES.get(b.role_archetype, self.B.POPULATION_BASELINES["Workstation"])
        p10, p90 = base["p10"], base["p90"]
        out = []
        for i, f in enumerate(self.names):
            val = fv.get(f, 0.0)
            out.append(1.0 if val > p90[i] * 2 else (0.5 if val < p10[i] / 2 else 0.0))
        return out

    def step(self, w, detail):
        """One window, all entities: record, then (as live) learn when final < 0.65. -> dict of window scores."""
        iso = self.forest.entity_scores(w) if self.forest is not None else {}
        agg = {k: [] for k in SCORES}
        rows, new_e = [], 0
        for ent, vec in w["v1"].items():
            fv, obs = _fv(self.names, vec)
            b = self.bl.get(ent)
            if b is None:
                b = self.bl[ent] = self.Quiet(ent)
            combined = b.anomaly_score(fv)                 # unchanged real call
            ent_s, pop_s = b._entity_score(fv), b._population_score(fv)
            i = iso.get(ent, 0.0)
            final = 0.7 * combined + 0.3 * i if i > 0 else combined
            cells, zs, warm, info = [], [], [], []
            for n, o in zip(self.names, obs):
                t = b.trackers[n]
                z = t.peek(fv[n]) if t.is_warmed_up else 0.0
                active = fv[n] != 0.0 or (t.ema is not None and (t.ema != 0.0 or t.var != 0.0))
                cells.append(AG.Cell(z=z, warm=t.is_warmed_up, observed=o, informative=active))
                zs.append(z), warm.append(t.is_warmed_up), info.append(active)
            if not any(warm):
                new_e += 1
            agg["live_entity"].append(ent_s), agg["live_population"].append(pop_s), agg["live_final"].append(final)
            vals = {k: f(cells) for k, f in AG.FUNCS.items()}
            for k, v in vals.items():
                if v is not None:
                    agg[k].append(v)
            if detail:
                rows.append({"entity": ent, "z": zs, "warm": warm, "observed": obs, "informative": info, "value": [fv[n] for n in self.names],
                             "pop_violation": self._pop_violations(b, fv), "entity_s": ent_s, "pop_s": pop_s, "iso": i, "final": final,
                             "cand": {k: v for k, v in vals.items()}})
            if final < LIVE_ALERT:
                b.update(fv)                               # unchanged real call: the baseline learns exactly what the live baseline learns
        out = {k: (max(v) if v else float("nan")) for k, v in agg.items()}
        self.win[id(w)] = out
        if detail:
            self.detail[id(w)] = rows
        self.new_entity_rows[id(w)] = [new_e, len(w["v1"])]
        return out

    def fit(self, fit_windows, baseline_windows):
        if self.streamed_baseline:
            return
        for i in CAND._ordered(baseline_windows):
            self.step(baseline_windows[i], False)
        self.streamed_baseline = True

    def stream(self, windows, detail=True):
        """Evaluation windows, in time order, continuing from the baseline state (as LiveReplay.score_windows)."""
        if any(id(w) not in self.win for w in windows):
            for i in CAND._ordered(windows):
                if id(windows[i]) not in self.win:
                    self.step(windows[i], detail)

    def scores(self, name, windows):
        self.stream([w for w in windows if id(w) not in self.win])
        return [self.win[id(w)][name] for w in windows]


class View(RE.Candidate):
    """One named score of a shared Recorder, as a research_eval Candidate (so the same evaluate() path scores it)."""

    def __init__(self, rec, name):
        self.rec, self.sname = rec, name
        self.name = "m41d_" + name

    def describe(self):
        return {"name": self.name, "score": self.sname, "source": "Recorder over the real EntityBaseline"}

    def fit(self, fit_windows, baseline_windows):
        self.rec.fit(fit_windows, baseline_windows)

    def score_windows(self, windows):
        return self.rec.scores(self.sname, windows)
