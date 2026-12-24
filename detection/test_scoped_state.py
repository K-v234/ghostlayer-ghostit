"""AI-06/08, DET-05: per-process and per-source caches in the detection engine are scoped by tenant, machine and boot.
Run: python3 detection/test_scoped_state.py"""
import os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.environ.setdefault("GHOST_INTERNAL_SECRET", "x")
import engine as E

a = {"customer_id": "t1", "machine_id": "m1", "boot_id": "b1"}
b = {"customer_id": "t2", "machine_id": "m2", "boot_id": "b1"}
c = {"customer_id": "t1", "machine_id": "m1", "boot_id": "b2"}
assert E._scope(a) != E._scope(b) != E._scope(c) and E._scope(a) != E._scope(c)
assert E._scope({}) == ("", "", "")
cache = {}
cache[E._scope(a) + (100,)] = "winword.exe"
assert cache.get(E._scope(b) + (100,)) is None, "same pid on another endpoint is not the parent"
assert cache.get(E._scope(c) + (100,)) is None, "same pid after a reboot is not the parent"
assert cache.get(E._scope(a) + (100,)) == "winword.exe"
print("ALL PASSED")
