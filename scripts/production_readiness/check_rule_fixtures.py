#!/usr/bin/env python3
"""WI-DE-04: a change to detection logic must come with a test or golden fixture in the same change.
  check_rule_fixtures.py [BASE_REF]   (default origin/main; compares BASE_REF...HEAD)
Detection logic = detection/rules.py, detection/mitre.py, detection/chain_tracker.py, detection/behavioral/features.py and every non-test
detectors/*.py. Evidence = a changed or new test file (test_*.py anywhere) or a file under detection/golden/ or tests/.
Waiver: a commit message line `No-Fixture-Reason: <at least 10 characters>` (for a comment-only change, a rename, a refactor proven by the
golden corpus). The waiver is printed so a reviewer sees it. Reads git only."""
import fnmatch, os, re, subprocess, sys

LOGIC = ["detection/rules.py", "detection/mitre.py", "detection/chain_tracker.py", "detection/behavioral/features.py", "detectors/*.py"]


def is_logic(p):
    return any(fnmatch.fnmatch(p, g) for g in LOGIC) and not os.path.basename(p).startswith("test_")


def is_evidence(p):
    return os.path.basename(p).startswith("test_") and p.endswith(".py") or p.startswith(("detection/golden/", "tests/"))


def evaluate(changed, messages):
    logic = [p for p in changed if is_logic(p)]
    if not logic:
        return 0, "no detection logic changed"
    ev = [p for p in changed if is_evidence(p)]
    if ev:
        return 0, "detection logic changed (%s) with fixture/test evidence (%s)" % (", ".join(logic), ", ".join(ev[:5]))
    for m in messages:
        w = re.search(r"^No-Fixture-Reason:\s*(\S.{9,})$", m, re.M)
        if w:
            return 0, "WAIVED: %s (logic changed: %s)" % (w.group(1).strip(), ", ".join(logic))
    return 1, "detection logic changed without a test or golden fixture: %s. Add a fixture, or a commit line 'No-Fixture-Reason: <why>'." % ", ".join(logic)


def git(*a):
    return subprocess.run(["git", *a], capture_output=True, text=True, check=True).stdout


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "origin/main"
    changed = [l for l in git("diff", "--name-only", base + "...HEAD").splitlines() if l]
    msgs = git("log", "--format=%B%x00", base + "..HEAD").split("\x00")
    rc, why = evaluate(changed, msgs)
    print(("rule fixture check: ok - " if rc == 0 else "RULE FIXTURE CHECK: FAIL - ") + why)
    return rc


if __name__ == "__main__":
    sys.exit(main())
