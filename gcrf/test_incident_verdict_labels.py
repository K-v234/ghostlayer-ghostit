"""Label rows from incident verdicts (pure, no database): python -m pytest gcrf/test_incident_verdict_labels.py"""
import os
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for p in (ROOT, os.path.join(ROOT, "detection")):
    if p not in sys.path:
        sys.path.insert(0, p)

from gcrf import incident_verdicts as IV   # noqa: E402
from gcrf import learn_proposals as LP     # noqa: E402


def row(i, rules, verdict="false_positive", by="alice", tenant="t1", host="pc-1", at=None):
    return {"incident_id": "inc-%d" % i, "tenant_id": tenant, "host": host, "severity": "high", "technique_id": "T1059", "rules": rules,
            "verdict": verdict, "verdict_by": by, "verdict_at": at or time.time()}


def test_one_rule_gives_a_per_rule_label_several_rules_do_not():
    one = IV.label_row(row(1, ["C14_EXPLORER_POWERSHELL"]))
    assert one["features"]["rule"] == "C14_EXPLORER_POWERSHELL" and one["outcome_id"] == "inc-1"
    many = IV.label_row(row(2, ["C14_X", "C10_Y"]))
    assert "rule" not in many["features"] and many["features"]["rules"] == ["C14_X", "C10_Y"]    # which one was wrong is unknown
    none = IV.label_row(row(3, []))
    assert "rule" not in none["features"]


def test_incident_verdicts_feed_the_proposer_like_isolation_outcomes_do():
    rows = [IV.label_row(row(1, ["C14_X"], by="alice")), IV.label_row(row(2, ["C14_X"], by="bob")), IV.label_row(row(3, ["C14_X"], by="alice"))]
    out = LP.propose(rows)
    assert len(out["drafts"]) == 1 and out["drafts"][0]["rule"] == "C14_X" and out["drafts"][0]["tenant"] == "t1"
    assert out["drafts"][0]["machine"] == "pc-1"


def test_one_real_attack_blocks_the_draft_and_asks_for_review():
    rows = [IV.label_row(row(1, ["C14_X"], by="alice")), IV.label_row(row(2, ["C14_X"], by="bob")), IV.label_row(row(3, ["C14_X"], by="carol")),
            IV.label_row(row(4, ["C14_X"], verdict="true_positive", by="dave"))]
    out = LP.propose(rows)
    assert out["drafts"] == [] and out["needs_review"]


def test_an_unrelated_rule_and_a_never_suppressible_rule_stay_out():
    rows = [IV.label_row(row(i, ["C15_EVT_RANSOMWARE"], by=("alice" if i % 2 else "bob"))) for i in range(1, 6)]
    assert LP.propose(rows)["drafts"] == []
