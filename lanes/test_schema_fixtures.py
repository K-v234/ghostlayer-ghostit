"""WI-ID-06: the frozen v1 event bytes written by earlier senders must keep decoding in the Python consumers (same files the gateway test uses)."""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ingest_pb2 as pb

FX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "gateway", "tests", "fixtures")

def load(name):
    e = pb.Event(); e.ParseFromString(open(os.path.join(FX, name), "rb").read()); return e

def test_full_fixture_decodes():
    e = load("event_v1_full.bin")
    assert (e.schema_version, e.event_id, e.monotonic_sequence) == (1, "etw.1790000000000.7", 42)
    assert (e.tenant_id, e.endpoint_id, e.source_platform) == ("customer-test-001", "win-test-01", "windows")
    assert (e.process.pid, e.process.ppid, e.process.comm) == (4242, 4, "cmd.exe")
    assert e.process.start_time_ns == 1790000000000000001
    assert e.attributes["canonical_type"] == "process_exec"

def test_minimal_linux_fixture_decodes():
    e = load("event_v1_minimal_linux.bin")
    assert (e.event_id, e.event_type, e.source_platform, e.process.pid) == ("ebpf.b.1", "exec", "linux", 0)

def test_unknown_future_field_is_ignored():
    e = load("event_future_unknown_field.bin")
    assert e.event_id == "etw.1790000000000.7" and e.monotonic_sequence == 42

if __name__ == "__main__":
    for n, f in list(globals().items()):
        if n.startswith("test_") and callable(f):
            f(); print("ok", n)
