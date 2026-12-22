"""Who an event belongs to comes from the client certificate, never from an agent-supplied attribute.
Run: PYTHONPATH=<dir with ingest_pb2> python3 lanes/test_identity_attributes.py"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ingest_pb2 as pb
import ghost_events as g


def ev(**attrs):
    e = pb.Event()
    e.event_id, e.tenant_id, e.endpoint_id, e.event_type = "x", "customer-test-001", "win-test-01", "file_open"
    for k, v in attrs.items():
        e.attributes[k] = v
    return e


def test_attributes_cannot_replace_the_certificate_identity():
    d = g.event_to_legacy(ev(machine_id="ORIONX", customer_id="other-tenant", pid="7"), 1)
    assert (d["machine_id"], d["customer_id"]) == ("win-test-01", "customer-test-001"), d
    assert (d["reported_machine_id"], d["reported_customer_id"]) == ("ORIONX", "other-tenant")
    assert d["pid"] == 7          # ordinary attributes still pass through, typed


def test_a_matching_claim_is_not_reported():
    d = g.event_to_legacy(ev(machine_id="win-test-01"), 1)
    assert d["machine_id"] == "win-test-01" and "reported_machine_id" not in d


def test_pipeline_event_carries_the_certificate_machine_id():
    assert g.to_pipeline_event(ev(machine_id="ORIONX"))["machine_id"] == "win-test-01"


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
    print("identity attributes: OK")


def test_unknown_account_marker_reaches_the_detectors_as_a_real_boolean():
    d = g.event_to_legacy(ev(uid_known="false", _bool="uid_known"), 1)
    assert d["uid_known"] is False, d
