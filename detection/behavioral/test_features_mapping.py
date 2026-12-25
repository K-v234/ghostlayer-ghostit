"""WI-DL-07: the behavioural feature vector must read both platforms' event names and must not present an unmeasured value as measured."""
import os, sys, tempfile, logging
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
os.environ.setdefault("GHOST_INTERNAL_SECRET", "test-only")
os.environ.setdefault("GHOST_STATE_DIR", tempfile.mkdtemp())
sys.path[:0] = [ROOT, os.path.join(ROOT, "detection"), os.path.join(ROOT, "pipeline")]
logging.disable(logging.CRITICAL)
from detection.behavioral import features as F   # noqa: E402


def vec(events, sec=15.0):
    w = F.FeatureWindow("e", window_sec=sec)
    for e in events:
        w.add_event(e)
    return w.compute()


def test_auth_failures_are_counted_per_hour():
    v = vec([{"type": "auth_failure"}] * 3, sec=3600.0)
    assert v["auth_failure_rate"] == 3.0
    assert vec([{"type": "exec", "pid": 1, "ppid": 0}])["auth_failure_rate"] == 0.0


def test_windows_names_count_like_linux_names():
    lin = vec([{"type": "exec", "pid": 5, "ppid": 4, "path": "/usr/bin/curl"}, {"type": "connect", "daddr": "1.2.3.4"}])
    win = vec([{"type": "process_exec", "pid": 5, "ppid": 4, "path": "C:\\Windows\\System32\\certutil.exe"}, {"type": "net_connect", "daddr": "1.2.3.4"}])
    for k in ("proc_spawn_rate", "proc_spawn_diversity", "lolbin_access_ct", "network_conn_rate", "network_dst_diversity"):
        assert lin[k] == win[k] and win[k] > 0, k


def test_windows_file_write_counts_as_a_write_and_sensitive_extension():
    v = vec([{"type": "file_write", "path": "C:/Users/a/report.docx"}])
    assert v["file_write_rate"] > 0 and v["unique_file_ext_writes"] > 0


def test_a_non_lolbin_windows_image_is_not_a_lolbin():
    assert vec([{"type": "process_exec", "pid": 5, "ppid": 4, "path": "C:\\Program Files\\App\\app.exe"}])["lolbin_access_ct"] == 0
    assert F._is_lolbin("/usr/bin/curl") and not F._is_lolbin("/usr/bin/ls") and not F._is_lolbin("")


def test_unmeasured_features_are_declared_and_really_constant():
    assert F.UNAVAILABLE_FEATURES <= set(F.BEHAVIORAL_FEATURES) and F.ESTIMATED_FEATURES <= set(F.BEHAVIORAL_FEATURES)
    busy = vec([{"type": "exec", "pid": i, "ppid": 1} for i in range(1, 50)] + [{"type": "connect", "daddr": "9.9.9.%d" % i} for i in range(30)])
    for k in F.UNAVAILABLE_FEATURES:
        assert busy[k] == 0.0, k
    assert busy["network_bytes_out"] == busy["network_conn_rate"] * 1500       # an estimate, declared as such
    assert "auth_failure_rate" not in F.UNAVAILABLE_FEATURES                     # now measured


if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_") and callable(f):
            f(); print("ok", n)
