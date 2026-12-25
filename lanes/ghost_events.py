"""Shared decoding of gateway events (Protobuf) for the replicated-topic lanes.

event_to_legacy()   -> dict shape the detectors already read (superset)
to_pipeline_event() -> dict shape the old pipeline ingest stores (agent-style fields only)
"""
import time
from collections import OrderedDict

import ingest_pb2 as pb

NUMERIC_ATTRS = ("coalesced", "pid", "ppid", "uid", "gid", "dport", "sport")
# Fields the gateway derives from the mTLS certificate; agent-supplied attributes with these names are ignored.
IDENTITY_KEYS = ("customer_id", "machine_id")
PIPELINE_KEYS = ("pid", "ppid", "uid", "gid", "comm", "args", "path", "type", "ts",
                 "score", "coalesced", "daddr", "dport", "source_ip", "file", "host", "machine_id")


def decode(raw):
    """Return an Event, or None when the bytes are not a gateway event."""
    try:
        ev = pb.Event()
        ev.ParseFromString(raw)
    except Exception:
        return None
    return ev if ev.event_id and ev.tenant_id else None


def _split_dest(path):
    """Destination text 'ip:port' or '[ipv6]:port' -> (ip, port); (None, None) if it is not one.
    The sensor sends a connect's destination only as this text in the 'path' attribute."""
    import ipaddress
    if not path or not isinstance(path, str) or ":" not in path:
        return None, None
    host, _, port = path.rpartition(":")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if not port.isdigit():
        return None, None
    n = int(port)
    if not 0 < n < 65536:
        return None, None
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return None, None
    return host, n


def resolve_comm(comm, exe):
    """A process started through a file descriptor has the descriptor number as its kernel name
    (comm '9'). When the agent sent the executable path, use the program's real name for rules."""
    if not comm or not comm.isdigit() or not exe:
        return comm
    name = exe.rsplit("/", 1)[-1]
    if name.endswith(" (deleted)"):
        name = name[:-len(" (deleted)")]
    return name[:15] or comm


def event_to_legacy(ev, event_id):
    d = {
        "id": event_id,
        "type": ev.event_type,
        "event_type": ev.event_type,
        "ts": ev.event_time_ns,
        "received_at": ev.ingest_time_ns // 1_000_000_000,
        "host": ev.endpoint_id,
        "machine_id": ev.endpoint_id,
        "customer_id": ev.tenant_id,
        "source_platform": ev.source_platform,
        "event_uuid": ev.event_id,
        "score": 0,
    }
    if ev.HasField("process"):
        p = ev.process
        d.update({"pid": p.pid, "ppid": p.ppid, "comm": resolve_comm(p.comm, p.exe_path), "args": p.cmdline, "path": p.exe_path})
        if p.exe_path:
            # the agent's own `exe` field travels as process.exe_path; give it back under its own name (the detectors that need
            # the real program behind a process, e.g. a verified sudo, read "exe"; "path" may be overwritten by an event's own path)
            d["exe"] = p.exe_path
        if d["comm"] != p.comm:
            d["kernel_comm"] = p.comm
    if ev.HasField("user"):
        d["uid"] = ev.user.uid
    # The wire format carries extra fields as strings; the sender lists which of them
    # were numbers (_num) or booleans (_bool) so the detectors get the original types.
    nums = set(filter(None, ev.attributes.get("_num", "").split(",")))
    bools = set(filter(None, ev.attributes.get("_bool", "").split(",")))
    for k, v in ev.attributes.items():
        if k in ("_num", "_bool"):
            continue
        if k in IDENTITY_KEYS:
            # Who an event belongs to comes from the client certificate (the gateway stamps tenant_id/endpoint_id on the message).
            # An agent-supplied attribute must never replace it: a Windows collector reports its own hostname as machine_id, and a
            # hostile or buggy agent could otherwise name another tenant's customer_id. Keep the claim for forensics only.
            if str(d.get(k, "")) != v:
                d["reported_" + k] = v
            continue
        if k == "score":
            try:
                d[k] = float(v)
            except ValueError:
                pass
        elif k in nums or k in NUMERIC_ATTRS:
            try:
                d[k] = int(v)
            except ValueError:
                try:
                    d[k] = float(v)
                except ValueError:
                    if k not in NUMERIC_ATTRS:
                        d[k] = v  # a malformed pid/uid/port is dropped, never passed on as text
        elif k in bools:
            d[k] = (v == "true")
        else:
            d[k] = v
    # A connect carries its destination only as 'ip:port' text; the network rules need daddr/dport.
    if d.get("event_type") == "connect" and not d.get("daddr"):
        _ip, _port = _split_dest(d.get("path"))
        if _ip:
            d["daddr"], d["dport"] = _ip, _port
    # FILE-FROM-PATH: the sensor reports the file a syscall touched as "path"; the detection rules read "file"
    # (the old pipeline filled it when storing). A connect's path is "ip:port", not a file.
    if not d.get("file") and d.get("path") and d.get("type") != "connect" and d.get("event_type") != "connect":
        d["file"] = d["path"]
    return d


def to_pipeline_event(ev):
    legacy = event_to_legacy(ev, 0)
    return {k: legacy[k] for k in PIPELINE_KEYS if k in legacy}


class Deduper:
    """Bounded memory of recent event ids (the gateway is at-least-once)."""

    def __init__(self, size=50000):
        self._seen = OrderedDict()
        self._size = size

    def seen_before(self, key):
        if key in self._seen:
            self._seen.move_to_end(key)
            return True
        self._seen[key] = None
        if len(self._seen) > self._size:
            self._seen.popitem(last=False)
        return False


    def forget(self, key):
        """Let a key be accepted again (an event whose processing failed and whose message is being re-read)."""
        self._seen.pop(key, None)


class IdAllocator:
    """Local, increasing ids for events that have not been stored yet."""

    def __init__(self):
        self._n = time.time_ns() // 1000

    def next(self):
        self._n += 1
        return self._n
