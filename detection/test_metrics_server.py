import importlib.util, os, re, sys, types, urllib.error, urllib.request
here = os.path.dirname(os.path.abspath(globals().get("__file__", "x")))
spec = importlib.util.spec_from_file_location("metrics_under_test", os.path.join(here, "metrics_server.py"))
ms = importlib.util.module_from_spec(spec); sys.modules["metrics_under_test"] = ms; spec.loader.exec_module(ms)
ok = 0
def chk(c, m):
    global ok
    if not c: print("FAIL:", m); sys.exit(1)
    ok += 1
mod = types.ModuleType("fake_engine_mod")
mod._BG = {"obs_sent": 5, "obs_dropped": 1, "batches_failed": 2, "post_dropped": 3}
sys.modules["fake_engine_mod"] = mod
class Src: stats = {"events": 10, "duplicates": 1, "malformed": 2, "shed": 3}; _max_lag = 150000
class Ck: stats = {"saved": 4, "errors": 0, "skipped_unchanged": 9, "restored": {}}
class Eng: __module__ = "fake_engine_mod"
e = Eng(); e._topic_src = Src(); e._ckpt = Ck()
text = ms.render(e)
lines = [l for l in text.split("\n") if l]
metric = [l for l in lines if not l.startswith("#")]
chk(all(re.match(r"^[a-zA-Z_:][a-zA-Z0-9_:]* -?[0-9.]+$", l) for l in metric), "every sample line is valid exposition format")
for want in ("ghostit_detection_topic_shed_total 3", "ghostit_detection_topic_events_total 10", "ghostit_detection_post_dropped_total 3",
             "ghostit_detection_obs_sent_total 5", "ghostit_detection_dna_dropped_total 0", "ghostit_detection_topic_max_lag 150000",
             "ghostit_detection_checkpoint_saved_total 4"):
    chk(want in metric, "present: " + want)
chk(sum(1 for l in lines if l.startswith("# TYPE")) == len(metric), "one TYPE line per sample")
bare = ms.render(object())
chk("ghostit_detection_obs_sent_total 0" in bare and "topic_max_lag" not in bare, "an engine without the sources renders zeros and no lag gauge")
srv = ms.start(e, host="127.0.0.1", port=0)
chk(srv is not None, "server started")
port = srv.server_address[1]
r = urllib.request.urlopen("http://127.0.0.1:%d/metrics" % port, timeout=5)
body = r.read().decode()
chk(r.status == 200 and r.headers["Content-Type"].startswith("text/plain") and "ghostit_detection_topic_shed_total 3" in body, "GET /metrics")
try:
    urllib.request.urlopen("http://127.0.0.1:%d/other" % port, timeout=5); chk(False, "404 expected")
except urllib.error.HTTPError as ex:
    chk(ex.code == 404, "other paths are 404")
chk(ms.start(e, host="127.0.0.1", port=port) is None, "a busy port is logged and ignored, never raised")
srv.shutdown(); srv.server_close()
print("OK", ok)
