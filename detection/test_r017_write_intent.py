"""R017 (persistence location write) must not fire on a read-only open of a unit file."""
from rules import check_event

P = "/etc/systemd/system/ghostit-agent.service.d/isolation-allow.conf"


def _ev(**kw):
    return {"type": "open", "comm": "cat", "pid": 5, "file": P, **kw}


def _r017(ev):
    d = check_event(ev)
    return d is not None and d.rule_id == "R017"


def test_read_only_open_is_not_a_persistence_write():
    assert not _r017(_ev(flags=0))             # O_RDONLY


def test_write_opens_still_alert():
    for fl in (1, 2, 0o101, 0o1101, 0o2001):   # WRONLY, RDWR, CREAT|WRONLY, TRUNC, APPEND
        assert _r017(_ev(flags=fl)), fl


def test_missing_flags_keep_old_behaviour():
    assert _r017(_ev())
    assert _r017({"type": "write", "comm": "cat", "pid": 5, "file": P})
