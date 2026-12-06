import importlib.util, os, sys, types
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
for name, path in (("detection", os.path.join(ROOT, "detection")), ("detection.behavioral", HERE)):
    m = types.ModuleType(name); m.__path__ = [path]; sys.modules[name] = m
sys.path.insert(0, os.path.join(ROOT, "detection"))
spec = importlib.util.spec_from_file_location("detection.behavioral.features", os.path.join(HERE, "features.py"))
features = importlib.util.module_from_spec(spec); sys.modules["detection.behavioral.features"] = features
spec.loader.exec_module(features)

def window(*evs):
    w = features.FeatureWindow(entity_id="x:0", window_sec=15.0)
    for e in evs:
        w.add_event(e)
    return w.compute()

per_min = 15.0 / 60.0
plain = {"type": "connect", "daddr": "1.1.1.1", "comm": "x"}
assert window(plain, plain)["network_conn_rate"] == 2 / per_min
assert window(plain, dict(plain, coalesced=5))["network_conn_rate"] == 6 / per_min      # 1 + 5 occurrences
assert window(dict(plain, coalesced="junk"))["network_conn_rate"] == 1 / per_min
assert window(dict(plain, coalesced=-3))["network_conn_rate"] == 1 / per_min
assert window(dict(plain, coalesced=10 ** 12))["network_conn_rate"] == 10000 / per_min   # capped
assert window({"type": "exec", "pid": 5, "ppid": 1, "path": "/bin/x", "coalesced": 9})["proc_spawn_rate"] == 1 / per_min
print("feature weight tests: ok (6 checks)")
