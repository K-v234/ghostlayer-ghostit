"""Runs the Windows evaluation from run folders, with the independence rule enforced.
  dev:   python3 -m model_pipeline.gie.win_eval dev  --base DAYDIR --run DEVDIR
  test:  python3 -m model_pipeline.gie.win_eval test --base DAYDIR --run TESTDIR --dev-json DEVDIR/dev.json
A folder holds events.jsonl, capture.jsonl and (optional) resources.jsonl (see win_export, send_logs). dev writes DEVDIR/dev.json. test compares against the dev result and records
the scorer code hash in TESTDIR/test_runs.jsonl AFTER the report printed: the test variants are for ONE run per frozen scorer version. A second run with the same code is refused unless
--allow-rerun-reason "why" is given (the reason is logged); changing a scorer, feature or threshold after seeing test results means those variants are no longer independent."""
import argparse
import hashlib
import json
import os
import sys
import time

from . import family_eval as F

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCORER_FILES = ("model_pipeline/gie/family_eval.py", "model_pipeline/gie/lab.py", "model_pipeline/gie/capture.py", "detection/behavioral/features_v2.py")


def scorer_hash(root=ROOT, files=SCORER_FILES):
    h = hashlib.sha256()
    for f in files:
        with open(os.path.join(root, f), "rb") as fh:
            h.update(f.encode() + b"\0" + fh.read() + b"\0")
    return h.hexdigest()[:16]


def previous_test_runs(ledger):
    if not os.path.exists(ledger):
        return []
    with open(ledger) as f:
        return [json.loads(x) for x in f if x.strip()]


def main(argv=None, host_default="win-test-01"):
    p = argparse.ArgumentParser(prog="win_eval")
    p.add_argument("mode", choices=("dev", "test"))
    p.add_argument("--base", required=True, help="folder of the working-day baseline (events.jsonl, capture.jsonl)")
    p.add_argument("--run", required=True, help="folder of the evaluation capture (events.jsonl, capture.jsonl, resources.jsonl)")
    p.add_argument("--host", default=host_default)
    p.add_argument("--dev-json", default="", help="test only: the dev result to compare against")
    p.add_argument("--allow-rerun-reason", default="")
    p.add_argument("--budgets", default="20,50,100,200")
    a = p.parse_args(argv)
    j = os.path.join
    for d, names in ((a.base, ("events.jsonl", "capture.jsonl")), (a.run, ("events.jsonl", "capture.jsonl"))):
        for n in names:
            if not os.path.exists(j(d, n)):
                sys.exit("refused: %s is missing" % j(d, n))
    ledger = j(a.run, "test_runs.jsonl")
    code = scorer_hash()
    if a.mode == "test":
        if not a.dev_json or not os.path.exists(a.dev_json):
            sys.exit("refused: test needs --dev-json (the dev result) so regressions are shown")
        same = [x for x in previous_test_runs(ledger) if x.get("scorer_hash") == code]
        if same and not a.allow_rerun_reason:
            sys.exit("refused: the test variants were already run with this scorer code (%s, %s). They are for one run per frozen version. If this run is only a re-run for a reason that "
                     "does not look at new results (for example the first one crashed after printing), give --allow-rerun-reason \"...\"" % (code, same[-1].get("when")))
    argv2 = ["--host", a.host, "--platform", "windows", "--train-events", j(a.base, "events.jsonl"), "--train-capture", j(a.base, "capture.jsonl"),
             "--eval-events", j(a.run, "events.jsonl"), "--eval-capture", j(a.run, "capture.jsonl"), "--baseline-split", "blocks", "--budgets", a.budgets,
             "--splits", a.mode, "--json", j(a.run, "%s.json" % a.mode)]
    if os.path.exists(j(a.run, "resources.jsonl")):
        argv2 += ["--resources", j(a.run, "resources.jsonl")]
    if a.mode == "test":
        argv2 += ["--compare", a.dev_json]
    rc = F.main(argv2)
    if a.mode == "test" and rc == 0:
        with open(ledger, "a") as f:
            f.write(json.dumps({"scorer_hash": code, "when": time.strftime("%Y-%m-%d %H:%M:%S"), "reason": a.allow_rerun_reason}) + "\n")
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
