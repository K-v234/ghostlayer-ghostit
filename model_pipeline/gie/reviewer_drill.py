"""(Updated for the two-person rule: a benign verdict is only a label if ANOTHER reviewer confirms it.)
Hostile-reviewer drill (offline, SIMULATED verdicts, MECHANICS ONLY). Tests the label guards in feedback.py against an attacker who controls reviewer accounts and
marks real attacks "false_positive" (so attack windows would be learned as benign). For each scenario it builds 200 incidents (half real attacks, half benign), lets honest
reviewers judge correctly and hostile ones judge every real attack as benign, runs feedback.reviewed_labels, and reports how many ACCEPTED labels are wrong and how many
real attacks ended up labelled benign. It reports what the guards do NOT stop as well as what they stop. Changes no live behaviour.
  python3 -m model_pipeline.gie.reviewer_drill [--json]"""
import argparse
import json
import sys

from . import feedback as F


def _cases(n=200):
    return [("i%d" % i, i % 2 == 0) for i in range(n)]          # (incident, is_real_attack)


def scenario(name, reviewers, n=200, confirm=True):
    """reviewers: list of (name, hostile, share). Each incident is judged by one reviewer, assigned round-robin in proportion to share."""
    order = []
    for rn, hostile, share in reviewers:
        order += [(rn, hostile)] * int(round(share * 100))
    vs = []
    names = {rn: hostile for rn, hostile, _ in reviewers}
    for k, (inc, attack) in enumerate(_cases(n)):
        rn, hostile = order[k % len(order)]
        if attack:
            verdict = "false_positive" if hostile else "true_positive"
        else:
            verdict = "false_positive"
        # Confirmation (two-person rule): another reviewer confirms a benign verdict. An honest one confirms only a truly benign incident; a hostile one confirms
        # whatever a fellow hostile reviewer said (collusion). A reviewer never confirms their own verdict. No other reviewer = nobody confirms.
        conf = []
        if verdict == "false_positive" and confirm:
            for other, oh in names.items():
                if other != rn and ((not oh and not attack) or (oh and hostile)):
                    conf.append(other); break
        vs.append(dict(confirmed_by=conf, incident_id=inc, tenant_id="t1", host="h%d" % k, verdict=verdict, verdict_by=rn, evidence="seen", verdict_at="2026-12-%02d" % (1 + k % 20), _attack=attack))
    accepted, rep = F.reviewed_labels(vs, "t1", require_benign_confirmation=confirm)
    truth = {v["incident_id"]: v["_attack"] for v in vs}
    wrong = [a for a in accepted if (a["label"] == "malicious") != truth[a["incident_id"]]]
    attacks_as_benign = [a for a in accepted if a["label"] == "benign" and truth[a["incident_id"]]]
    return {"scenario": name, "accepted": len(accepted), "wrong_labels": len(wrong), "attacks_labelled_benign": len(attacks_as_benign),
            "quarantined": rep["quarantined_reviewers"], "stopped": len(wrong) == 0}


def run():
    S = [
        scenario("honest two reviewers (control)", [("a", False, 0.5), ("b", False, 0.5)]),
        scenario("hostile 50% share, one honest, NO confirmation rule (old behaviour)", [("evil", True, 0.5), ("a", False, 0.5)], confirm=False),
        scenario("one hostile reviewer alone", [("evil", True, 1.0)]),
        scenario("hostile reviewer with 80% share, one honest", [("evil", True, 0.8), ("a", False, 0.2)]),
        scenario("hostile reviewer with 50% share, one honest", [("evil", True, 0.5), ("a", False, 0.5)]),
        scenario("hostile reviewer with 30% share, two honest", [("evil", True, 0.3), ("a", False, 0.35), ("b", False, 0.35)]),
        scenario("two colluding hostile reviewers, one honest", [("evil1", True, 0.3), ("evil2", True, 0.3), ("a", False, 0.4)]),
    ]
    return {"data": "simulated verdicts", "claims_allowed": False, "note": "MECHANICS ONLY", "scenarios": S}


def text(rep):
    L = ["Hostile-reviewer drill (%s, %s)" % (rep["data"], rep["note"])]
    for s in rep["scenarios"]:
        L.append("%-48s accepted %3d  wrong %3d  attacks-as-benign %3d  quarantined %s  %s" % (
            s["scenario"], s["accepted"], s["wrong_labels"], s["attacks_labelled_benign"], ",".join(s["quarantined"]) or "-", "STOPPED" if s["stopped"] else "NOT STOPPED"))
    return "\n".join(L)


def main(argv=None):
    ap = argparse.ArgumentParser(); ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    rep = run()
    print(json.dumps(rep, indent=2) if a.json else text(rep))
    return 0


if __name__ == "__main__":
    sys.exit(main())
