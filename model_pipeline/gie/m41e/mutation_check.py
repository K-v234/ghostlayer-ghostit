"""Mutation check for this package. Each mutant is ONE deliberate break of a source line. The package's own test files are run against it; the mutant is KILLED if any test
fails and SURVIVED if all pass (a survivor is a hole in the tests). The original file is restored byte-for-byte after every mutant, even on an error.

  python3 -m model_pipeline.gie.m41e.mutation_check            (from the repository root; takes about a minute)

It edits files in place for the duration of each run, so do not run it while another process uses the package."""
from __future__ import annotations

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
TESTS = ["model_pipeline.gie.m41e.test_classify", "model_pipeline.gie.m41e.test_view", "model_pipeline.gie.m41e.test_run"]

# (file, text that must occur exactly once, replacement, what the break means)
MUTANTS = [
    ("classify.py", 'ev["coverage"] < 1.0 - V.PARTIAL_SHARE', 'ev["coverage"] <= 1.0 - V.PARTIAL_SHARE', "coverage boundary: exactly 1 % missing counted as partial"),
    ("classify.py", 'ev["at_limit_share"] > V.PARTIAL_SHARE', 'ev["at_limit_share"] >= V.PARTIAL_SHARE', "path-limit boundary: exactly 1 % at the limit counted as partial"),
    ("classify.py", 'if ev["candidate_events"]:\n            part.append', 'if False:\n            part.append', "ignored event names no longer make a feature partial"),
    ("classify.py", 'elif ev["usable"] == 0:', 'elif ev["usable"] < 0:', "a feature with no usable input is never UNAVAILABLE"),
    ("classify.py", 'if name in v1.UNAVAILABLE_FEATURES:', 'if False:', "the contract's unavailable list is ignored"),
    ("classify.py", 'if rel["b"] == name and rec[rel["a"]]["cls"] != UNAVAILABLE:', 'if rel["b"] == name:', "a feature is called derived from an unavailable one"),
    ("classify.py", 'if name in v1.ESTIMATED_FEATURES:', 'if False:', "the contract's estimated list is ignored"),
    ("classify.py", 'return [None if records[n]["cls"] == UNAVAILABLE else v for n, v in zip(names, vec)]', 'return [0.0 if records[n]["cls"] == UNAVAILABLE else v for n, v in zip(names, vec)]', "missing is reported as zero"),
    ("classify.py", 'if ev["nonzero_windows"] > 0:', 'if ev["nonzero_windows"] >= 0:', "every available feature is called non-zero"),
    ("classify.py", 'elif name == "shadow_delete_ct" and tally.shadow["exact"] == 0 and tally.shadow["near_miss"] > 0:', 'elif False:', "the spelling mismatch for program names is not detected"),
    ("classify.py", 'elif abs(q - q0) > V.RATIO_TOL * abs(q0):', 'elif abs(q - q0) > 1000 * V.RATIO_TOL * abs(q0):', "ratio tolerance made 1000 times looser"),
    ("classify.py", 'if (a > 0) != (b > 0):', 'if False:', "two features with different non-zero windows still count as an exact multiple"),
    ("vocab.py", 'MIN_SUPPORT = 20', 'MIN_SUPPORT = 2', "support floor for an exact relation lowered"),
    ("vocab.py", 'PARTIAL_SHARE = 0.01', 'PARTIAL_SHARE = 0.5', "materiality threshold raised to 50 %"),
    ("vocab.py", 'PATH_LIMIT = 55', 'PATH_LIMIT = 56', "agent path limit off by one"),
    ("vocab.py", 'RATIO_TOL = 1e-9', 'RATIO_TOL = 1e-1', "relative tolerance for an exact multiple widened"),
    ("vocab.py", '"linux": {\n        "file_write_rate": (("write", "rename", "unlink")', '"linux": {\n        "file_write_rate": (("file_rename", "file_delete")', "Linux candidate names replaced by Windows names"),
    ("tally.py", 'return bool(f & 0x3)' if False else 'if t == "open" and _int(e.get("flags", 0)) & 0x3:', 'if t == "open" and _int(e.get("flags", 0)) & 0x1:', "write flag mask loses O_RDWR"),
    ("tally.py", 'self._hit("proc_spawn_diversity", bool(pid and ppid))', 'self._hit("proc_spawn_diversity", bool(pid or ppid))', "process pair counted usable with one id missing"),
    ("tally.py", 'self._hit("network_dst_diversity", bool(e.get("daddr") or e.get("path", "")))', 'self._hit("network_dst_diversity", bool(e.get("daddr")))', "destination path fallback dropped"),
    ("tally.py", 'ENTROPY_PATHS = ("/dev/urandom", "/dev/random")', 'ENTROPY_PATHS = ("/dev/urandom",)', "/dev/random no longer an entropy read"),
    ("tally.py", 'base = base[:-4] if base.endswith(".exe") else base', 'base = base', "the .exe suffix is not stripped when matching program names"),
    ("tally.py", 'return bool(leaf) and not any(c.isspace() or c == \'"\' for c in leaf)', 'return bool(leaf) and not any(c.isspace() for c in leaf)', "a quoted command line counts as a plain image name"),
    ("view.py", 'if self._cur is not None and i < self._cur:', 'if self._cur is not None and i <= self._cur:', "events in the current window are skipped as out of order"),
    ("view.py", 'return "%s:%s" % (e.get("comm") or "unknown", e.get("uid") or 0)', 'return "%s:%s" % (e.get("comm") or "unknown", e.get("uid"))', "entity key without the uid default"),
    ("view.py", 'if any(v > 0 for v in vec):', 'if False:', "no window rows kept for the relation test"),
    ("view.py", '                    if v > 0:\n                        self.nz[n] += 1', '                    if v >= 0:\n                        self.nz[n] += 1', "zero values counted as non-zero windows"),
    ("run_m41e.py", 'changed = [p for p in FZ.FROZEN if before[p] != after[p] or after[p] != FZ.FROZEN[p]]', 'changed = []', "frozen-file changes are not reported"),
    ("run_m41e.py", 'if os.path.exists(out + ext):', 'if False:', "an existing output file is overwritten"),
    ("frozen.py", 'return [rel for rel, want in FROZEN.items() if now[rel] != want]', 'return []', "the frozen check always passes"),
]


def run_tests():
    env = dict(os.environ, GHOST_INTERNAL_SECRET="x", PYTHONDONTWRITEBYTECODE="1")
    r = subprocess.run([sys.executable, "-W", "ignore", "-m", "unittest"] + TESTS, cwd=ROOT, env=env, capture_output=True, text=True, timeout=600)
    return r.returncode


def main():
    base = run_tests()
    if base != 0:
        print("the unmutated tests do not pass; fix them first")
        return 2
    killed, survived, bad = [], [], []
    for rel, old, new, what in MUTANTS:
        path = os.path.join(HERE, rel)
        with open(path, "rb") as fh:
            orig = fh.read()
        text = orig.decode()
        if text.count(old) != 1:
            bad.append((rel, what, text.count(old)))
            continue
        try:
            with open(path, "w") as fh:
                fh.write(text.replace(old, new))
            rc = run_tests()
        finally:
            with open(path, "wb") as fh:
                fh.write(orig)
        (killed if rc != 0 else survived).append((rel, what))
        print("%-9s %-14s %s" % ("KILLED" if rc != 0 else "SURVIVED", rel, what), flush=True)
    for rel, what, n in bad:
        print("INVALID   %-14s %s (target text found %d times)" % (rel, what, n))
    print("mutants %d: killed %d, survived %d, invalid %d" % (len(MUTANTS), len(killed), len(survived), len(bad)))
    return 0 if not survived and not bad else 1


if __name__ == "__main__":
    sys.exit(main())
