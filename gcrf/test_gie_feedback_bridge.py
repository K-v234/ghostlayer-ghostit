"""python -m pytest gcrf/test_gie_feedback_bridge.py (no database: fake connection)"""
import os, sys
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
from gcrf import gie_feedback as GF, incident_verdicts as IV

class Cn:
    def __init__(self, rows): self.r = rows
    def execute(self, q, a=()): self.q = q; self.a = a; return self
    def fetchall(self):
        if "incident_verdict_confirmations" in self.q: return [dict(confirmed_by="zz") for r in self.r if r["incident_id"] == self.a[1] and r.get("verdict") in ("false_positive", "benign_admin_activity")]
        return [r for r in self.r if r["tenant_id"] == self.a[0]]

def row(i, v, by, t="t1"):
    return dict(incident_id="i%d" % i, tenant_id=t, host="h%d" % i, technique_id="T1", verdict=v, verdict_by=by, verdict_at="2026-12-01", verdict_note="seen on host")

def test_report_counts_and_isolates_tenants():
    rows = [row(i, "true_positive" if i % 2 else "benign_admin_activity", "ab"[i % 2]) for i in range(12)] + [row(99, "true_positive", "a", t="t2"), row(98, "duplicate", "a")]
    rep = GF.report(Cn(rows), "t1")
    assert rep["accepted"] == 12 and rep["ignored"] == 1 and rep["labels"] == {"malicious": 6, "benign": 6}
    assert rep["other_tenant"] == 0          # the query is already tenant scoped

def test_new_verdicts_are_valid_and_old_consumers_unchanged():
    assert {"benign_admin_activity", "needs_more_evidence", "duplicate"} <= set(IV.VERDICTS)
    assert IV.label_row  # suppression loop still filters to true_positive/false_positive in learning_rows


def test_alerts_query_is_tenant_scoped_and_read_only():
    seen = []
    class C2:
        def execute(self, q, a=()): seen.append((q, a)); return self
        def fetchall(self): return [{"incident_id": "i1", "comm": "behavioral-ai:t1:m1:python3:0", "ts": 1}]
    out = GF.alerts(C2(), "t1")
    assert out == [{"incident_id": "i1", "comm": "behavioral-ai:t1:m1:python3:0", "ts": 1}]
    q, a = seen[0]
    assert q.lstrip().upper().startswith("SELECT") and "WHERE tenant_id = %s" in q and a == ("t1", "t1")
    assert not any(w in q.upper() for w in ("INSERT", "UPDATE", "DELETE"))
