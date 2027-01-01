"""Mutation check for this package. Each mutant is ONE deliberate break of a source line. The package's own test files are run against it; the mutant is KILLED if any test
fails and SURVIVED if all pass (a survivor is a hole in the tests). The original file is restored byte-for-byte after every mutant, even on an error.

  python3 -m model_pipeline.gie.m43.mutation_check            (from the repository root; takes about a minute)

It edits files in place for the duration of each run, so do not run it while another process uses the package.

Not mutated on purpose: the per-row `(a > 0) != (b > 0)` test in states.exact_relations. With the equal-count guard in front of it, any window where the two values
disagree about being non-zero also breaks the constant ratio, so removing it cannot change a result (an equivalent mutant)."""
from __future__ import annotations

import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
TESTS = ["model_pipeline.gie.m43.test_mapping", "model_pipeline.gie.m43.test_compare", "model_pipeline.gie.m43.test_run"]

# (file, text that must occur exactly once, replacement, what the break means)
MUTANTS = [
    ("extract.py", 'per_min = window_s / 60.0', 'per_min = window_s / 30.0', "per-minute scale wrong"),
    ("extract.py", '"m43_unique_ext_writes": float(len(self.exts)),', '"m43_unique_ext_writes": float(len(self.exts)) * 240.0,', "distinct count scaled by 240 (the corrected defect)"),
    ("extract.py", '"m43_ext_ratio": float(len(self.exts)) / max(self.ext_events, 1),', '"m43_ext_ratio": float(len(self.exts)) / max(self.write_path, 1),', "ratio uses writes only"),
    ("extract.py", '"m43_entropy_open_rate": self.entropy_exact / per_hr,', '"m43_entropy_open_rate": (self.entropy_exact + self.entropy_other) / per_hr,', "non-exact /dev paths counted as entropy reads"),
    ("extract.py", '"m43_write_rate": self.write_path / per_min,', '"m43_write_rate": (self.write_path + self.write_nopath) / per_min,', "writes without a path merged into the write rate"),
    ("extract.py", 'if plen(p) >= V.PATH_LIMIT:', 'if plen(p) > V.PATH_LIMIT:', "path-limit boundary off by one"),
    ("extract.py", 'if ext in self.v1.SENSITIVE_EXTENSIONS:', 'if ext:', "every extension counted as sensitive"),
    ("extract.py", '        elif t == V.UNLINK:\n            self.unlink += 1', '        elif t == V.UNLINK:\n            pass', "unlink events ignored"),
    ("extract.py", '            self.rename += 1\n            if p:', '            if p:', "rename events not counted for the rate"),
    ("extract.py", 'if t in self.v1.WRITE_TYPES or (t == "open" and _int(e.get("flags", 0)) & 0x3):', 'if t in self.v1.WRITE_TYPES:', "live write-like test loses open flags"),
    ("extract.py", 'if p in V.ENTROPY_PATHS:\n                self.entropy_exact += 1', 'if p.startswith("/dev/"):\n                self.entropy_exact += 1', "entropy path matched by prefix"),
    ("states.py", 'if cov < 1.0 - V.PARTIAL_SHARE:', 'if cov <= 1.0 - V.PARTIAL_SHARE:', "coverage boundary: exactly 1 % missing counted as partial"),
    ("states.py", 'ev["at_limit"] / ev["pathdep"] > V.PARTIAL_SHARE', 'ev["at_limit"] / ev["pathdep"] >= V.PARTIAL_SHARE', "path-limit boundary: exactly 1 % at the limit counted as partial"),
    ("states.py", 'if ap == 0:\n        return UNAVAILABLE', 'if ap < 0:\n        return UNAVAILABLE', "no events no longer UNAVAILABLE"),
    ("states.py", 'if us == 0:\n        return UNAVAILABLE', 'if us < 0:\n        return UNAVAILABLE', "no usable input no longer UNAVAILABLE"),
    ("states.py", 'cls_of.get(rel["a"], NONZERO) != UNAVAILABLE', 'True', "derived from an unavailable value"),
    ("states.py", 'if name in V.DIAGNOSTIC:', 'if False:', "diagnostic counts judged like features"),
    ("states.py", 'return None if cls == UNAVAILABLE else value', 'return value', "missing reported as a value"),
    ("states.py", 'if nonzero_windows > 0:\n        return NONZERO', 'if nonzero_windows >= 0:\n        return NONZERO', "every available value called non-zero"),
    ("states.py", 'elif abs(q - q0) > V.RATIO_TOL * abs(q0):', 'elif abs(q - q0) > 1000 * V.RATIO_TOL * abs(q0):', "ratio tolerance 1000 times looser"),
    ("states.py", 'for j in range(max(i + 1, later_from), n):', 'for j in range(i + 1, n):', "relations between live values are also tested"),
    ("vocab.py", 'MIN_SUPPORT = 20', 'MIN_SUPPORT = 2', "support floor lowered"),
    ("vocab.py", 'PARTIAL_SHARE = 0.01', 'PARTIAL_SHARE = 0.5', "materiality threshold raised"),
    ("vocab.py", 'PATH_LIMIT = 55', 'PATH_LIMIT = 56', "agent path limit off by one"),
    ("vocab.py", 'ENTROPY_PATHS = ("/dev/urandom", "/dev/random")', 'ENTROPY_PATHS = ("/dev/urandom",)', "/dev/random no longer an entropy path"),
    ("dupcheck.py", 'flag=("DUPLICATE_CANDIDATE" if abs(rho) >= V.CORR_FLAG else "")', 'flag=("DUPLICATE_CANDIDATE" if rho >= V.CORR_FLAG else "")', "negative correlation never flagged"),
    ("dupcheck.py", 'ranks[order[i:j + 1]] = (i + j) / 2.0 + 1.0', 'ranks[order[i:j + 1]] = float(i + 1)', "ties get the lowest rank"),
    ("dupcheck.py", 'if names[j] in skip:\n            continue', 'if False:\n            continue', "candidates without input are correlated"),
    ("view.py", 'if self._cur is not None and i < self._cur:', 'if self._cur is not None and i <= self._cur:', "events in the current window skipped as out of order"),
    ("view.py", 'return "%s:%s" % (e.get("comm") or "unknown", e.get("uid") or 0)', 'return "%s" % (e.get("comm") or "unknown")', "entity key without the uid"),
    ("view.py", 'if any(v > 0 for v in row):', 'if False:', "no window rows kept for the relation tests"),
    ("run_m43.py", 'changed = [p for p in FZ.FROZEN if before[p] != after[p] or after[p] != FZ.FROZEN[p]]', 'changed = []', "frozen-file changes not reported"),
    ("run_m43.py", 'if os.path.exists(out + ext):', 'if False:', "an existing output is overwritten"),
    ("run_m43.py", 'return 0 if r["reconcile_ok"] else 5', 'return 0', "a failed reconciliation exits 0"),
    ("run_m43.py", 'ok = ok and mine == theirs', 'ok = ok', "reconciliation never fails"),
    ("run_m43.py", 'usable=t["write_path"], pathdep=0, at_limit=0),\n        "m43_write_unresolved_rate"', 'usable=w, pathdep=0, at_limit=0),\n        "m43_write_unresolved_rate"', "write rate counts every write as usable"),
    ("run_m43.py", 'if F.family_of(e).startswith(F.OWN_PREFIX):', 'if False:', "own-engine events are fed"),
    ("rawtally.py", 'self.c["entropy_exact" if p in ENTROPY_EXACT else "entropy_other"] += 1', 'self.c["entropy_exact"] += 1', "raw tally counts every entropy event as exact"),
    ("run_m43.py", '"reproducible": same_in and same_digest and same_states and same_code and same_map and clean and same_host}', '"reproducible": same_digest and same_states}', "reproducible ignores input, code and mapping version"),
    ("run_m43.py", '"reproducible": same_in and same_digest and same_states and same_code and same_map and clean and same_host}', '"reproducible": same_digest and same_states and same_code and same_map}', "reproducible ignores the input hash"),
    ("run_m43.py", '"reproducible": same_in and same_digest and same_states and same_code and same_map and clean and same_host}', '"reproducible": same_in and same_digest and same_states and same_map}', "reproducible ignores the code SHA"),
    ("run_m43.py", '"reproducible": same_in and same_digest and same_states and same_code and same_map and clean and same_host}', '"reproducible": same_in and same_digest and same_states and same_code}', "reproducible ignores the mapping version"),
    ("run_m43.py", '"reproducible": same_in and same_digest and same_states and same_code and same_map and clean and same_host}', '"reproducible": same_in and same_digest and same_states and same_code and same_map}', "reproducible ignores the working-tree state"),
    ("run_m43.py", '"reproducible": same_in and same_digest and same_states and same_code and same_map and clean and same_host}', '"reproducible": same_in and same_digest and same_states and same_code and same_map and clean}', "reproducible ignores the host"),
    ("run_m43.py", 'same_host = isinstance(a.get("host"), str) and bool(a.get("host")) and a.get("host") == b.get("host")', 'same_host = a.get("host") == b.get("host")', "an empty or missing host counts as the same"),
    ("run_m43.py", 'same_host = isinstance(a.get("host"), str) and bool(a.get("host")) and a.get("host") == b.get("host")', 'same_host = bool(a.get("host")) and a.get("host") == b.get("host")', "a non-string host counts as valid"),
    ("run_m43.py", 'same_host = isinstance(a.get("host"), str) and bool(a.get("host")) and a.get("host") == b.get("host")', 'same_host = isinstance(a.get("host"), str) and bool(a.get("host"))', "two different hosts count as the same"),
    ("run_m43.py", 'clean = a.get("clean_worktree") is True and b.get("clean_worktree") is True', 'clean = a.get("clean_worktree") is True or b.get("clean_worktree") is True', "one clean tree is enough"),
    ("run_m43.py", 'clean = a.get("clean_worktree") is True and b.get("clean_worktree") is True', 'clean = bool(a.get("clean_worktree")) and bool(b.get("clean_worktree"))', "a truthy non-boolean counts as clean"),
    ("run_m43.py", 'same_map = bool(a.get("mapping_version")) and a.get("mapping_version") == b.get("mapping_version")', 'same_map = a.get("mapping_version") == b.get("mapping_version")', "an empty mapping version counts as the same"),
    ("run_m43.py", 'return out.returncode == 0 and out.stdout.strip() == ""', 'return out.returncode == 0', "a dirty tree counts as clean"),
    ("run_m43.py", 'return out.returncode == 0 and out.stdout.strip() == ""', 'return out.stdout.strip() == ""', "a failed git call counts as clean"),
    ("run_m43.py", 'except (OSError, subprocess.SubprocessError):\n        return False\n\n\ndef evidence', 'except (OSError, subprocess.SubprocessError):\n        return True\n\n\ndef evidence', "an unreadable tree counts as clean"),
    ("run_m43.py", 'r.update(host=host, code_sha=git_sha(), clean_worktree=git_clean(),', 'r.update(host=host, code_sha=git_sha(), clean_worktree=True,', "the worktree state is not recorded"),
    ("run_m43.py", 'same_code = bool(a.get("code_sha")) and a.get("code_sha") == b.get("code_sha")', 'same_code = a.get("code_sha") == b.get("code_sha")', "a missing code SHA counts as the same"),
    ("run_m43.py", 'same_states = sa == sb', 'same_states = True', "states never compared"),
    ("frozen.py", 'return [rel for rel, want in FROZEN.items() if now[rel] != want]', 'return []', "the frozen check always passes"),
    ("compare.py", 'c_only += int(c and not v)', 'c_only += int(c)', "changed-window count includes windows where both are non-zero"),
]


def run_tests():
    env = dict(os.environ, GHOST_INTERNAL_SECRET="x", PYTHONDONTWRITEBYTECODE="1")
    r = subprocess.run([sys.executable, "-W", "ignore", "-m", "unittest"] + TESTS, cwd=ROOT, env=env, capture_output=True, text=True, timeout=900)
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
            with open(path, "wb") as fh:
                fh.write(text.replace(old, new).encode())
            rc = run_tests()
        finally:
            with open(path, "wb") as fh:
                fh.write(orig)
        (killed if rc != 0 else survived).append((rel, what))
        print("%-9s %s: %s" % ("KILLED" if rc != 0 else "SURVIVED", rel, what), flush=True)
    for rel, what, n in bad:
        print("BAD MUTANT (pattern found %d times): %s: %s" % (n, rel, what))
    print("\nmutants %d: killed %d, survived %d, bad %d" % (len(MUTANTS), len(killed), len(survived), len(bad)))
    return 0 if not survived and not bad else 1


if __name__ == "__main__":
    sys.exit(main())
