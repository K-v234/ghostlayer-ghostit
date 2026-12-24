"""GHOST_JA4_DB points the fingerprinter at a mounted hash list (docker-compose.ja4.yml). python3 detectors/test_ja4_db_env.py"""
import json, os, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

d = tempfile.mkdtemp()
p = os.path.join(d, "known_c2.json")
json.dump({"hashes": ["t13d1516h2_aaaaaaaaaaaa_bbbbbbbbbbbb", "t13d1517h2_aaaaaaaaaaaa_bbbbbbbbbbbb"]}, open(p, "w"))
os.environ["GHOST_JA4_DB"] = p
from detectors import ja4_fingerprinter as m
f = m.JA4PlusFingerprinter()
assert len(f._c2_hashes) == 2, f._c2_hashes
# the shipped list loads and is not empty
os.environ["GHOST_JA4_DB"] = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data", "ja4_hashes", "known_c2.json")
import importlib; importlib.reload(m)
assert len(m.JA4PlusFingerprinter()._c2_hashes) >= 1
print("ALL PASSED")
