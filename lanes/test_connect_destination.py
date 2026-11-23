import sys, types, importlib.util
from types import SimpleNamespace as NS
import os
path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "ghost_events.py")
from unittest import mock
for _ in range(15):
    spec = importlib.util.spec_from_file_location("ge", path); m = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(m); break
    except ModuleNotFoundError as e:
        sys.modules[e.name] = mock.MagicMock()
    except ImportError as e:
        sys.modules[getattr(e, "name", None) or "pb"] = mock.MagicMock()
class A(dict): pass
def ev(t, attrs, comm="bash"):
    class E:
        event_type=t; event_time_ns=1; ingest_time_ns=2_000_000_000; endpoint_id="m"; tenant_id="t"
        source_platform="linux"; event_id="u"
        def __init__(s): s.attributes=attrs; s.process=NS(pid=5,ppid=1,comm=comm,cmdline="x",exe_path="/bin/bash"); s.user=NS(uid=1000)
        def HasField(s,n): return True
    return E()
L = lambda t,a: m.event_to_legacy(ev(t,a),1)
ok = 0
def chk(c,msg):
    global ok
    if not c: print("FAIL:",msg); sys.exit(1)
    ok += 1
d = L("connect", {"path":"192.0.2.1:9"}); chk((d.get("daddr"),d.get("dport"))==("192.0.2.1",9),"ipv4 connect")
d = L("connect", {"path":"[2001:db8::1]:443"}); chk((d.get("daddr"),d.get("dport"))==("2001:db8::1",443),"ipv6")
d = L("connect", {"path":"/run/dbus/socket"}); chk("daddr" not in d,"unix socket no daddr")
d = L("connect", {"path":"192.0.2.1:0"}); chk("daddr" not in d,"port 0")
d = L("connect", {"path":"192.0.2.1:70000"}); chk("daddr" not in d,"port range")
d = L("connect", {"path":"example.com:80"}); chk("daddr" not in d,"non-ip host")
d = L("open", {"path":"192.0.2.1:9"}); chk("daddr" not in d,"only connect events")
d = L("connect", {"path":"10.1.1.1:22","daddr":"8.8.8.8","dport":"53"}); chk((d["daddr"],d["dport"])==("8.8.8.8",53),"existing daddr kept")
d = L("connect", {"path":"1.2.3.4:abc"}); chk("daddr" not in d,"bad port text")
d = L("connect", {}); chk("daddr" not in d,"no path")
print("OK", ok)
