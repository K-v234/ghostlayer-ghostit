"""Assertion script: the session/state file is replaced atomically."""
import json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from atomic_file import write_json_atomic
d = tempfile.mkdtemp(); p = d + "/s.json"
write_json_atomic(p, {"a": 1})
assert json.load(open(p)) == {"a": 1} and not os.path.exists(p + ".tmp")
assert oct(os.stat(p).st_mode & 0o777) == "0o600"
class Bad:  # not serialisable: the write fails halfway
    pass
try:
    write_json_atomic(p, {"b": Bad()}); raise SystemExit("should have failed")
except TypeError:
    pass
assert json.load(open(p)) == {"a": 1}, "the old file must survive a failed write"
assert not os.path.exists(p + ".tmp"), "no temp file left behind"
print("ALL PASSED")
