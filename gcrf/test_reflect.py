"""python -m pytest gcrf/test_reflect.py (no database: fake connection routed by query text)"""
import os, sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "detection")))
from gcrf import reflect as R

NOW = 1_800_000_000.0


class Cn:
    def __init__(self, verdicts, incidents=()):
        self.v, self.i, self.q = verdicts, incidents, ""
        self.log = []

    def execute(self, q, a=()):
        self.q, self.a = q, a
        self.log.append(q)
        return self

    def fetchall(self):
        q = self.q
        if "FROM incidents" in q:
            return list(self.i)
        if "FROM response_outcomes" in q:
            return []
        if "incident_verdict_confirmations" in q:
            return [dict(confirmed_by="zz") for r in self.v if r["incident_id"] == self.a[1] and r["verdict"] in ("false_positive", "benign_admin_activity")]
        if "FROM incident_verdicts WHERE tenant_id" in q:
            return [dict(r, verdict_note=r.get("verdict_note", "seen on host")) for r in self.v if r["tenant_id"] == self.a[0]]
        if "FROM incident_verdicts WHERE verdict IN" in q:
            return [dict(r, rules=[], features={}) for r in self.v if r["verdict"] in ("true_positive", "false_positive")]
        if "FROM incident_verdicts" in q:
            return list(self.v)
        return []


def v(i, verdict, by, t="t1"):
    return dict(incident_id="i%d" % i, tenant_id=t, host="h%d" % i, technique_id="T1", verdict=verdict, verdict_by=by, verdict_at="2026-12-20")


def test_empty_loop_reports_blockers_not_zeros_as_success():
    rep = R.reflect(Cn([]), now=NOW, env={})
    assert any("no human verdicts" in b for b in rep["blockers"])
    assert rep["retrain"]["blocked"] and not rep["retrain"]["build_candidate"]
    assert any("retrain policy" in b for b in rep["blockers"])


def test_single_reviewer_blocks_labels():
    rep = R.reflect(Cn([v(i, "true_positive", "a") for i in range(12)]), now=NOW, env={})
    assert rep["tenants"]["t1"]["reviewers"] == 1 and rep["tenants"]["t1"]["labels_accepted"] == 0   # 12 labels from one person are quarantined
    assert any("only 1 reviewer" in b for b in rep["blockers"])


def test_two_reviewers_pass_and_policy_numbers_gate_the_trigger():
    rows = [v(i, "true_positive" if i % 2 else "false_positive", "ab"[i % 2]) for i in range(12)]
    env = {"GCRF_RETRAIN_MIN_GAP_DAYS": "7", "GCRF_RETRAIN_MIN_NEW_REVIEWED": "10"}
    rep = R.reflect(Cn(rows), now=NOW, env=env)
    assert rep["tenants"]["t1"]["labels_accepted"] == 12
    assert rep["retrain"]["build_candidate"] is True and "authority" in rep["retrain"]
    rep2 = R.reflect(Cn(rows), now=NOW, env={"GCRF_RETRAIN_MIN_GAP_DAYS": "7", "GCRF_RETRAIN_MIN_NEW_REVIEWED": "50"})
    assert rep2["retrain"]["build_candidate"] is False


def test_prom_output_is_valid_and_has_heartbeat():
    out = R.prom(R.reflect(Cn([v(1, "true_positive", "a")]), now=NOW, env={}))
    assert "ghostit_reflect_last_run_timestamp_seconds %d" % int(NOW) in out
    for line in out.splitlines():
        assert line.startswith("#") or line.split("{")[0].split(" ")[0].startswith("ghostit_reflect_")
    assert 'ghostit_reflect_verdicts{tenant="t1",verdict="true_positive"} 1' in out


def test_read_only():
    c = Cn([v(1, "true_positive", "a")])
    R.reflect(c, now=NOW, env={})
    assert not any(w in q.upper() for q in c.log for w in ("INSERT", "UPDATE", "DELETE", "ALTER"))
    R.text(R.reflect(c, now=NOW, env={}))


def test_one_verdict_among_many_incidents_is_not_reported_as_none():
    incs = [dict(incident_id="i%d" % i, tenant_id="t1", created_at=NOW - 3600, rules=[]) for i in range(400)]
    rep = R.reflect(Cn([v(0, "true_positive", "a")], incs), now=NOW, env={})
    assert rep["measure"]["coverage"]["with_verdict"] == 1
    assert not any("none has a human verdict" in b for b in rep["blockers"])      # share rounds to 0.0 but one verdict exists
    rep0 = R.reflect(Cn([], incs), now=NOW, env={})
    assert any("none has a human verdict" in b for b in rep0["blockers"])
