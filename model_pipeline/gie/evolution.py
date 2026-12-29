"""Evolution report generator (directive section 11): turns measured weaknesses into DRAFT improvement proposals in the directive's nine-field format.

  python3 -m model_pipeline.gie.evolution --signals signals.json [--out proposals.md]

It only reads a signals file (misses, false-alarm excess, telemetry gaps, drift, deception coverage, event-source audit; each item comes from a harness report or a detector Finding)
and writes text. It never merges, signs, deploys, opens a PR, trains or runs a model; the module imports no network, process or git facilities (a test checks this).
Every proposal is a DRAFT that needs a named human decision; "expected benefit" is stated as a hypothesis to be measured, never as a number, and the evidence is only what the
signals carry (each item names its source). Proposals are deterministic: same signals, same ids and text."""
import argparse
import hashlib
import json
from dataclasses import dataclass, field

CATEGORIES = ("new detection rule", "improved feature extraction", "new behavioural model", "better temporal analysis", "updated baseline",
              "improved deception placement", "safer recovery capsule", "sensor reliability improvement")
FIELDS = ("problem", "evidence", "change", "benefit", "regressions", "security", "resources", "evaluation", "rollback")
MAX_PROPOSALS = 20


class ProposalError(ValueError):
    pass


@dataclass
class Proposal:
    category: str
    problem: str
    evidence: list            # [{"source": ..., "item": ..., "value": ...}]
    change: str
    benefit: str
    regressions: str
    security: str
    resources: str
    evaluation: str
    rollback: str
    status: str = "draft"
    needs_human_decision: bool = True
    proposal_id: str = field(default="")

    def validate(self):
        if self.category not in CATEGORIES:
            raise ProposalError("unknown category %r" % self.category)
        for f in FIELDS:
            v = getattr(self, f)
            if f == "evidence":
                if not isinstance(v, list) or not v or not all(isinstance(e, dict) and e.get("source") and e.get("item") for e in v):
                    raise ProposalError("evidence needs at least one item naming its source")
            elif not isinstance(v, str) or not v.strip():
                raise ProposalError("%s must not be empty" % f)
        if self.status != "draft" or not self.needs_human_decision:
            raise ProposalError("a generated proposal is a draft that needs a human decision")
        return self


def _mk(category, problem, evidence, change, benefit, regressions, security, resources, evaluation, rollback):
    p = Proposal(category, problem, evidence, change, benefit, regressions, security, resources, evaluation, rollback)
    p.proposal_id = "EV-" + hashlib.sha256((category + "|" + problem).encode()).hexdigest()[:10]
    return p.validate()


ROLLBACK = "Land as a pull request on a feature branch; if the evaluation is worse than the recorded baseline, close the PR. Nothing is deployed until a named person approves; to undo after approval, revert the merge."
SEC_NEUTRAL = "No change to trust boundaries, keys, signing or command paths; the change stays offline and read-only until a person approves a deployment."


def from_signals(sig):
    out = []
    for m in sig.get("misses") or []:
        rec = m.get("recall")
        if isinstance(rec, (int, float)) and not isinstance(rec, bool) and rec < 1.0:
            out.append(_mk("new detection rule" if rec == 0 else "improved feature extraction",
                           "Attack scenario %s (%s, %s) is missed: recall %.2f over %s run(s)." % (m.get("scenario"), m.get("family", "?"), m.get("platform", "?"), rec, m.get("runs", "?")),
                           [{"source": m.get("source", "family_eval report"), "item": "recall:%s" % m.get("scenario"), "value": rec}],
                           "Find which behaviour the scenario shows that no current feature sees, add it as a feature or rule on a feature branch.",
                           "Hypothesis: the scenario is detected. Not a number; to be measured on the held-out test split.",
                           "More false alarms on benign look-alikes of this scenario; resource cost of one more feature.",
                           SEC_NEUTRAL, "One more feature or rule evaluated per window; measure with the existing benchmark.",
                           "Re-run win_eval dev, then test once with the code frozen; compare with the recorded numbers including false alarms per day.", ROLLBACK))
    for f in sig.get("false_alarms") or []:
        pd, bud = f.get("per_day"), f.get("budget")
        if isinstance(pd, (int, float)) and isinstance(bud, (int, float)) and pd > bud:
            out.append(_mk("improved feature extraction",
                           "Scorer %s raises %.0f false alarms per day against a budget of %.0f." % (f.get("scorer"), pd, bud),
                           [{"source": f.get("source", "family_eval report"), "item": "false_alarms_per_day:%s" % f.get("scorer"), "value": pd}],
                           "Study the benign windows that cross the threshold; add the missing context (program, destination, parent) or lengthen the baseline.",
                           "Hypothesis: fewer false alarms at equal recall. Not a number; to be measured.",
                           "Lost recall on scenarios that look like the benign windows removed.",
                           SEC_NEUTRAL, "Possibly a longer benign baseline capture (lab time).",
                           "Compare dev and test results before and after, recall and false alarms together, with the independence check.", ROLLBACK))
    for g in sig.get("telemetry_gaps") or []:
        out.append(_mk("sensor reliability improvement",
                       "Telemetry problem on %s: %s." % (g.get("machine"), g.get("kind")),
                       [{"source": g.get("source", "sensor_health finding"), "item": "%s:%s" % (g.get("kind"), g.get("machine")), "value": g.get("detail", "")}],
                       "Find why the agent stopped, slowed or dropped events on this host and fix the cause or report it earlier.",
                       "Hypothesis: the gap is explained and no longer silent. Not a number; to be measured.",
                       "A noisier health signal if the thresholds are tightened.",
                       "A blinded agent is an attack signal: keep the silence finding independent of the agent.", "None expected.",
                       "Replay the capture through sensor_health and confirm the finding names the gap; stop the agent in the lab and confirm detection time.", ROLLBACK))
    for d in sig.get("drift") or []:
        out.append(_mk("updated baseline",
                       "Baseline drift on %s: %s is %.1f spreads from the frozen anchor." % (d.get("machine"), d.get("feature"), float(d.get("shift_spreads", 0))),
                       [{"source": d.get("source", "baseline_guard finding"), "item": "drift:%s:%s" % (d.get("machine"), d.get("feature")), "value": d.get("shift_spreads")}],
                       "A person decides whether this is a real change of workload (reset the anchor with a named approver) or an attack (investigate).",
                       "Hypothesis: the baseline matches the machine again, or the cause is found.",
                       "Accepting an attacker's slow shift as normal if the anchor is reset without review.",
                       "Anchor resets need a named approver; do not automate.", "A new probation period after a reset.",
                       "After a reset, replay recent windows and confirm no flagged window entered the new baseline.", ROLLBACK))
    cov = sig.get("deception") or {}
    for d in (cov.get("never_exercised") or []):
        out.append(_mk("improved deception placement",
                       "Decoy %s has never been touched and never been exercised by a drill." % d,
                       [{"source": cov.get("source", "deception coverage"), "item": "never_exercised:%s" % d, "value": cov.get("coverage_fraction")}],
                       "Exercise it from the lab network, or move it to where attackers on that platform look.",
                       "Hypothesis: the decoy is shown to alert. Not a number; to be measured.",
                       "A decoy on a busy path may attract benign scanners (false triggers).",
                       "Decoys on customer networks stay off by default; lab only until reviewed.", "None expected.",
                       "Trigger it once in the lab and show a hit with a named actor; record the false-trigger count.", ROLLBACK))
    au = sig.get("source_audit") or {}
    for t, r in sorted((au.get("types") or {}).items()):
        if isinstance(r, dict) and r.get("feeds") and not r.get("delivered"):
            out.append(_mk("sensor reliability improvement",
                           "The agent source defines event type %s but a capture shows it NOT DELIVERED." % t,
                           [{"source": au.get("source", "win_source_audit"), "item": "events:%s" % t, "value": r.get("events")}],
                           "Build and test the producer in the agent (needs a Windows build), or remove the type so it is not mistaken for coverage.",
                           "Hypothesis: the type arrives in a lab capture and the feature for it becomes observable.",
                           "More agent event volume and CPU.",
                           "Agent change: signed release and staged rollout only, after captures are finished.", "Agent CPU and event volume to be benchmarked.",
                           "Rebuild the agent in the lab, repeat the capture, run win_source_audit and confirm DELIVERED.", ROLLBACK))
    return out[:MAX_PROPOSALS]


def render(proposals):
    L = ["# Evolution proposals (drafts: nothing here is merged, signed or deployed)", ""]
    for i, p in enumerate(proposals, 1):
        L.append("## %d. %s: %s [%s]" % (i, p.category, p.problem, p.proposal_id))
        L.append("Status: DRAFT. A named person must decide.")
        for n, k in enumerate(FIELDS, 1):
            v = getattr(p, k)
            if k == "evidence":
                v = "; ".join("%s (%s) = %s" % (e["item"], e["source"], e.get("value")) for e in v)
            L.append("%d. %s: %s" % (n, k.capitalize(), v))
        L.append("")
    if not proposals:
        L.append("No weaknesses in the signals given. That is not proof there are none.")
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--signals", required=True)
    ap.add_argument("--out")
    a = ap.parse_args(argv)
    with open(a.signals, encoding="utf-8") as fh:
        props = from_signals(json.load(fh))
    txt = render(props)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as fh:
            fh.write(txt + "\n")
    else:
        print(txt)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
