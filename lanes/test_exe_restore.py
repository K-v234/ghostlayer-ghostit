"""The agent's `exe` (real program behind a process) and `exe_trusted` must reach the detectors under those names."""
import ingest_pb2 as pb
from ghost_events import event_to_legacy


def _setuid_event(exe_path="/usr/lib/cargo/bin/sudo", trusted=True):
    e = pb.Event(schema_version=1, tenant_id="t", endpoint_id="h", event_id="x", event_type="setuid", event_time_ns=1763800000000000000)
    e.process.pid, e.process.comm, e.process.exe_path = 4242, "sudo", exe_path
    e.user.uid = 1000
    if trusted:
        e.attributes.update({"exe_trusted": "true", "flags": "0", "_bool": "exe_trusted", "_num": "flags"})
    return e


def test_exe_and_exe_trusted_arrive_under_their_names():
    d = event_to_legacy(_setuid_event(), 1)
    assert d["exe"] == "/usr/lib/cargo/bin/sudo"
    assert d["exe_trusted"] is True


def test_no_exe_path_means_no_exe_key_and_no_trust():
    d = event_to_legacy(_setuid_event(exe_path="", trusted=False), 2)
    assert "exe" not in d and d.get("exe_trusted") is not True


def test_an_events_own_path_does_not_hide_exe():
    e = _setuid_event()
    e.attributes.update({"path": "/tmp/something"})
    d = event_to_legacy(e, 3)
    assert d["exe"] == "/usr/lib/cargo/bin/sudo" and d["path"] == "/tmp/something"


if __name__ == "__main__":
    test_exe_and_exe_trusted_arrive_under_their_names()
    test_no_exe_path_means_no_exe_key_and_no_trust()
    test_an_events_own_path_does_not_hide_exe()
    print("exe restore: OK")
