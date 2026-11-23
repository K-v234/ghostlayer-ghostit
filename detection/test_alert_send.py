import ast, os, sys, time, logging, json
path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "engine.py")
src = open(path, encoding="utf-8").read()
tree = ast.parse(src)
fn = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "send_to_pipeline"][0]
ok = 0
def chk(c, m):
    global ok
    if not c: print("FAIL:", m); sys.exit(1)
    ok += 1
names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}
chk(not ({"urlopen", "socket", "urllib", "Request"} & names), "no blocking network calls inside send_to_pipeline")
class Tag:
    tactic = "Execution"; technique_id = "T1059"
    class kill_chain:
        @staticmethod
        def label(): return "x"
class Pub:
    def __init__(s): s.sent = []; s.serviced = 0
    def publish(s, a): s.sent.append(a)
    def service(s): s.serviced += 1
    def stats_line(s): return "ok"
class Ident:
    def stamp(s, evs, t):
        for e in evs: e.setdefault("machine_id", "m1")
pub = Pub()
ns = {"get_mitre_tag": lambda r: Tag, "_IDENTITY": Ident(), "time": time, "log": logging.getLogger("t"), "json": json,
      "_alert_publisher": lambda: pub}
exec(compile(ast.Module([fn], []), path, "exec"), ns)
class D:
    def __init__(s, r): s.rule_id = r; s.title = "t"; s.description = "desc " + r; s.confidence = 80; s.severity = "high"; s.evidence = [{"pid": 4, "customer_id": "c1", "ts": 77}]
ns["send_to_pipeline"]([], "h", 1); chk(pub.sent == [] and pub.serviced == 0, "empty is a no-op")
ns["send_to_pipeline"]([D("R004"), D("R005")], "h", 1)
chk(len(pub.sent) == 2 and pub.serviced == 1, "every detection published, then serviced")
a = pub.sent[0]
chk(a["comm"] == "detection:R004" and a["customer_id"] == "c1" and a["machine_id"] == "m1" and a["source_ts"] == 77 and a["file"] == "desc R004" and a["alert"] is True, "alert fields preserved")
chk("playbook:available" in a["reasons"] and any(r.startswith("tactic:") for r in a["reasons"]), "reasons keep playbook and mitre tags")
sup = [n for c in tree.body if isinstance(c, ast.ClassDef) for n in c.body if isinstance(n, ast.FunctionDef) and n.name == "_fetch_supplemental"]
chk(sup and "_alert_publisher" in ast.unparse(sup[0]), "spool retried every cycle from _fetch_supplemental")
print("OK", ok)
