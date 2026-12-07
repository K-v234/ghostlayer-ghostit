import ast, os, sys, json, logging
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import alert_publisher

def load(path, cls, names, ns):
    for node in ast.walk(ast.parse(open(path).read())):
        if isinstance(node, ast.ClassDef) and node.name == cls:
            for b in node.body:
                if isinstance(b, ast.FunctionDef) and b.name in names:
                    exec(compile(ast.Module(body=[b], type_ignores=[]), path, "exec"), ns)

class Boom:
    def __getattr__(self, n): raise AssertionError("socket touched: " + n)
ns = {"json": json, "log": logging.getLogger("t"), "socket": Boom(), "BehavioralAlert": object}  # engine.py uses postponed annotations; the exec'd copy needs the name
load(os.path.join(HERE, "behavioral", "engine.py"), "BehavioralAIEngine", {"_forward", "_forward_dict"}, ns)
class F: pass
F._forward, F._forward_dict = ns["_forward"], ns["_forward_dict"]
class NoEncode:
    def to_event(self): raise AssertionError("alert encoded although the forward is off")

f = F(); f._tcp_forward = False; f._forward(NoEncode())
assert "_fwd_q" not in f.__dict__                      # no queue, no thread
f = F(); f._tcp_forward = False; got = []; f.alert_sink = got.append
f._forward_dict({"a": 1}); assert got == [{"a": 1}]
f = F(); f._tcp_forward = False
def bad(_): raise RuntimeError("x")
f.alert_sink = bad; f._forward_dict({"a": 1})            # logged, not raised
f = F(); f._tcp_forward = False; f.alert_sink = None; f._forward_dict({"a": 1})   # no socket use
raw = {"type": "cross_entity_spike", "alert": True, "score": 100, "fraction": 0.8, "spiking": 4, "total": 5,
       "entities": ["a:1", "b:2"], "ts": 1, "comm": "cross_entity_audit", "pid": 0, "description": "Coordinated anomaly: 4/5"}
os.environ["GHOST_TENANT_ID"] = "t1"
a = alert_publisher.cross_entity_alert(raw, now=1000.5)
assert a["comm"] == "detection:CROSS_ENTITY_SPIKE" and a["type"] == "detection" and a["alert"] is True and a["score"] == 100
assert a["customer_id"] == "t1" and a["machine_id"] == "detection"
assert a["ts"] == 1000500000000 and a["source_ts"] == a["ts"]
assert isinstance(a["reasons"], list) and "Coordinated anomaly" in a["file"] and "a:1" in a["file"]
assert alert_publisher.alert_id(a) != alert_publisher.alert_id(alert_publisher.cross_entity_alert(raw, now=1060.0))
json.dumps(a)
print("cross-entity sink tests: ok (5 checks)")
