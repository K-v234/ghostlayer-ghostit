import ast, os, time, logging
HERE = os.path.dirname(os.path.abspath(__file__))
fn = None
for node in ast.walk(ast.parse(open(os.path.join(HERE, "engine.py")).read())):
    if isinstance(node, ast.ClassDef) and node.name == "DetectionEngine":
        for b in node.body:
            if isinstance(b, ast.FunctionDef) and b.name == "run":
                fn = b
assert fn is not None
ns = {"time": time, "log": logging.getLogger("t")}
exec(compile(ast.Module(body=[fn], type_ignores=[]), "engine_run", "exec"), ns)
class C:
    def maybe_save(s): pass
    def save(s, force=False): pass
class Fake:
    poll = 0.0; window = 0
    def __init__(self, seq):
        self.seq = list(seq); self.waits = 0; self.cycles = 0; self._ckpt = C()
    def run_once(self):
        self.cycles += 1
        if not self.seq: raise KeyboardInterrupt()
        self._last_fetch_n = self.seq.pop(0); return 0
    def _wait_for_trigger(self): self.waits += 1
f = Fake([500, 500, 3, 0, 0, 500, 0]); ns["run"](f)
assert f.cycles == 8, f.cycles
assert f.waits == 3, f.waits      # waits only on idle cycles (the old loop waited after every cycle: 7)
print("run-loop drain test: ok")
