import ingest_pb2 as pb
from ghost_events import event_to_legacy


def test_numbers_bools_and_raw_ts_are_restored():
    e = pb.Event(schema_version=1, tenant_id="t", endpoint_id="h", event_id="x",
                 event_type="read", event_time_ns=1763800000000000000)
    e.attributes.update({"ts": "8182774485194", "flags": "7", "ok": "true", "path": "123",
                         "score": "10", "gid": "1000", "_num": "ts,flags,gid,score",
                         "_bool": "ok", "daddr": "1.2.3.4"})
    d = event_to_legacy(e, 5)
    assert d["flags"] == 7 and isinstance(d["flags"], int)
    assert d["flags"] & 0x1 and d["flags"] & 0x2      # the operation that crashed detection
    assert d["ts"] == 8182774485194                    # raw agent ts preserved
    assert d["ok"] is True and d["path"] == "123" and d["daddr"] == "1.2.3.4"
    assert d["score"] == 10.0 and d["gid"] == 1000
    assert "_num" not in d and "_bool" not in d


if __name__ == "__main__":
    test_numbers_bools_and_raw_ts_are_restored()
    print("typed restore: OK")
