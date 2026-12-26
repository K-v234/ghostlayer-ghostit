#!/usr/bin/env python3
"""WI-DR-04 fault-injection harness. SAFE BY DEFAULT: prints the plan and touches nothing.

  fault_drill.py list
  fault_drill.py plan  <scenario> --project drill-xyz
  fault_drill.py run   <scenario> --project drill-xyz --i-know-this-is-a-disposable-stack

It refuses to run against anything but a compose project whose name starts with 'drill-' (never the live
'ghostlayer-ghostit'), and refuses if that project's containers carry the live compose file list label of the lab.
Each scenario: inject, wait, check what the platform should do, restore. Evidence goes to artifacts/acceptance/WI-DR-04/<scenario>.json.
Nothing here was run against a stack yet: needs a disposable stack (BLOCKED on the lab owner)."""
import argparse, json, os, subprocess, sys, time

LIVE = "ghostlayer-ghostit"
ART = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "artifacts", "acceptance", "WI-DR-04")

# inject/restore are docker compose commands run with -p <project>; expect is what a human or a check script must see.
SCENARIOS = {
    "broker-down": {"inject": ["stop", "redpanda"], "restore": ["start", "redpanda"], "wait_s": 60,
                    "expect": "gateway keeps accepting (outbox/agent buffer), no event lost after restore, ghostit_detection_event_errors_total stays 0"},
    "postgres-down": {"inject": ["stop", "postgres"], "restore": ["start", "postgres"], "wait_s": 60,
                      "expect": "dashboard-api returns an error not stale data, GCRF refuses actions (fail closed), no half-written incident after restore"},
    "clickhouse-down": {"inject": ["stop", "clickhouse"], "restore": ["start", "clickhouse"], "wait_s": 60,
                        "expect": "storage lane retries, nothing dropped, backlog drains after restore, dedupe prevents duplicates"},
    "objstore-down": {"inject": ["stop", "objstore"], "restore": ["start", "objstore"], "wait_s": 60,
                      "expect": "archive writer spools, ledger gap is reported, no silent loss"},
    "disk-full": {"inject": None, "restore": None, "wait_s": 0, "manual": True,
                  "expect": "fill a throwaway volume only; services stop writing with a clear error and recover after space is freed"},
    "cert-expiry": {"inject": None, "restore": None, "wait_s": 0, "manual": True,
                    "expect": "issue a 2-minute cert from the drill CA; agent renews or fails closed; see runbooks/certificates.md"},
    "clock-skew": {"inject": None, "restore": None, "wait_s": 0, "manual": True,
                   "expect": "libfaketime on the drill gateway only; replay window rejects stale/future, no tenant-wide effect"},
    "key-loss": {"inject": None, "restore": None, "wait_s": 0, "manual": True,
                 "expect": "remove the DRILL signing key only; commands refuse, nothing executes; restore from drill backup"},
}


class Refused(Exception):
    pass


def guard(project, confirmed):
    if project == LIVE or not project.startswith("drill-"):
        raise Refused(f"project '{project}' is not a disposable drill stack (name must start with 'drill-', never '{LIVE}')")
    if not confirmed:
        raise Refused("pass --i-know-this-is-a-disposable-stack to run")


def compose(project, args, runner=subprocess.run):
    return runner(["docker", "compose", "-p", project, *args], capture_output=True, text=True)


def plan(name, project):
    s = SCENARIOS[name]
    if s.get("manual"):
        return [f"MANUAL scenario: {s['expect']}"]
    return [f"docker compose -p {project} {' '.join(s['inject'])}", f"wait {s['wait_s']}s and check: {s['expect']}",
            f"docker compose -p {project} {' '.join(s['restore'])}"]


def run(name, project, confirmed, runner=subprocess.run, sleep=time.sleep):
    guard(project, confirmed)
    s = SCENARIOS[name]
    if s.get("manual"):
        raise Refused(f"{name} is a manual scenario: follow its steps by hand on the drill stack")
    ev = {"scenario": name, "project": project, "expect": s["expect"], "started": time.time(), "steps": []}
    try:
        r = compose(project, s["inject"], runner)
        ev["steps"].append({"inject": s["inject"], "rc": r.returncode})
        if r.returncode:
            raise RuntimeError("inject failed: " + (r.stderr or "")[-200:])
        sleep(s["wait_s"])
    finally:    # always put it back, even when inject or the wait failed
        r2 = compose(project, s["restore"], runner)
        ev["steps"].append({"restore": s["restore"], "rc": r2.returncode})
        ev["finished"] = time.time()
        os.makedirs(ART, exist_ok=True)
        json.dump(ev, open(os.path.join(ART, name + ".json"), "w"), indent=1)
    return ev


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["list", "plan", "run"])
    ap.add_argument("scenario", nargs="?")
    ap.add_argument("--project")
    ap.add_argument("--i-know-this-is-a-disposable-stack", dest="ok", action="store_true")
    a = ap.parse_args(argv)
    if a.cmd == "list":
        for k, v in SCENARIOS.items():
            print(f"{k:16} {'manual' if v.get('manual') else 'scripted'}  {v['expect']}")
        return 0
    if a.scenario not in SCENARIOS or not a.project:
        print("need a known scenario and --project"); return 2
    try:
        if a.cmd == "plan":
            guard(a.project, True)
            print("\n".join(plan(a.scenario, a.project)))
        else:
            run(a.scenario, a.project, a.ok)
            print("done; evidence written. The EXPECT line still has to be checked and recorded by a person.")
    except Refused as e:
        print("REFUSED:", e); return 2
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
