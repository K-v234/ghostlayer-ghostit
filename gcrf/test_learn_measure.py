"""Run: python -m pytest gcrf/test_learn_measure.py"""
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from gcrf import learn_measure as M   # noqa: E402

DAY = 86400.0
NOW = 1_800_000_000.0


def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))


def inc(i, days_ago, rule="C14_X", tenant="t1"):
    return {"incident_id": "i%d" % i, "tenant_id": tenant, "created_at": NOW - days_ago * DAY, "rules": [rule]}


def entry(days_ago, rule="C14_X", tenant="t1"):
    return {"id": "e1", "tenant": tenant, "rule": rule, "created": iso(NOW - days_ago * DAY)}


def test_a_real_drop_after_enough_days_is_reported_with_the_numbers():
    incidents = [inc(i, 14 + i * 0.5) for i in range(14)] + [inc(100 + i, 1 + i) for i in range(2)]   # many before, two after
    r = M.measure(incidents, [entry(10)], [], now=NOW)["entries"][0]
    assert r["before_per_day"] > r["after_per_day"] and r["days_observed_after"] == 10.0
    assert r["status"].startswith("fewer incidents")


def test_too_early_is_said_plainly():
    r = M.measure([inc(1, 20)], [entry(3)], [], now=NOW)["entries"][0]
    assert r["status"].startswith("too early")


def test_a_real_attack_after_the_suppression_is_a_review_flag_even_if_volume_dropped():
    v = [{"incident_id": "i9", "tenant_id": "t1", "rules": ["C14_X"], "verdict": "true_positive", "verdict_at": NOW - 2 * DAY}]
    r = M.measure([inc(1, 20)], [entry(10)], v, now=NOW)["entries"][0]
    assert r["real_attacks_after"] == 1 and r["status"].startswith("REVIEW")


def test_other_tenants_and_rules_do_not_count():
    incidents = [inc(i, 12 + i * 0.1, tenant="other") for i in range(20)] + [inc(50, 11, rule="OTHER")]
    r = M.measure(incidents, [entry(10)], [], now=NOW)["entries"][0]
    assert r["before_per_day"] == 0 and r["status"] == "no drop in incidents"


def test_coverage_counts_only_judged_incidents_in_the_window():
    incidents = [inc(1, 1), inc(2, 2), inc(3, 3), inc(4, 40)]
    v = [{"incident_id": "i1", "verdict": "false_positive", "tenant_id": "t1"}, {"incident_id": "i2", "verdict": "unknown", "tenant_id": "t1"},
         {"incident_id": "i4", "verdict": "true_positive", "tenant_id": "t1"}]
    c = M.measure(incidents, [], v, now=NOW)["coverage"]
    assert (c["incidents"], c["with_verdict"], c["share"]) == (3, 1, 0.33)       # unknown is not a label; i4 is outside the window


def test_no_incidents_and_no_entries_do_not_divide_by_zero():
    rep = M.measure([], [], [], now=NOW)
    assert rep["coverage"]["share"] is None and "nothing to compare" in M.render(rep)
