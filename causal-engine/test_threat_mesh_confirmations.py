"""Assertion script: a Threat Mesh confirmation counts once per distinct, named deployment."""
import os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from threat_mesh import ThreatMesh

d = tempfile.mkdtemp(); m = ThreatMesh(d + "/mesh.duckdb")
b = lambda dep, fp="fp1": m.broadcast_immunity(dep, fp, "T", "T1", "c", "r", 0.9)
assert b("dep-a")["status"] == "broadcast"
for _ in range(5):
    r = b("dep-a"); assert r["status"] == "duplicate" and r["confirmations"] == 1, r  # one deployment repeating itself
assert b("dep-b")["confirmations"] == 2
assert b("dep-b")["confirmations"] == 2
assert b("unknown-deployment")["confirmations"] == 2   # unnamed never counts
assert b("")["confirmations"] == 2
assert b("dep-c")["confirmations"] == 3
# a signal first reported by an unnamed deployment starts at 1 and still takes real confirmations
assert b("unknown-deployment", "fp2")["status"] == "broadcast"
assert b("dep-a", "fp2")["confirmations"] == 2
# old data with an inflated count is reset to what can be vouched for
m.conn.execute("INSERT INTO immunity_signals VALUES ('old','dep-z','fp3','T','T1','c','r',0.9,1,9999999999,7)")
m.conn.close(); m2 = ThreatMesh(d + "/mesh.duckdb")
assert m2.conn.execute("SELECT confirmations FROM immunity_signals WHERE fingerprint='fp3'").fetchone()[0] == 1
print("ALL PASSED")
