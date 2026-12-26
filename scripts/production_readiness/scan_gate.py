#!/usr/bin/env python3
"""WI-SEC-01: run a scanner so that a broken tool is never read as a clean result.

  scan_gate.py bandit  [--baseline FILE] [--sarif OUT] [--update-baseline] -- <bandit args>
  scan_gate.py pip-audit|npm-audit|cargo-audit [...] -- <tool args>

Outcomes (exit code): 0 clean or only baselined findings; 1 NEW high/critical finding; 3 the tool itself failed
(not installed, crashed, unreadable output) - printed as TOOL FAILURE, never as 'no findings'.
Findings are keyed without line numbers so unrelated edits do not resurface them.
"""
import argparse, hashlib, json, subprocess, sys

HERE = __file__.rsplit("/", 1)[0]
BASELINE = HERE + "/scan_baseline.json"


class ToolFailure(Exception):
    pass


def run(cmd):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True)
    except FileNotFoundError as e:
        raise ToolFailure(f"{cmd[0]} not found: {e}")
    return p


def parse_bandit(cmd):
    p = run(["bandit", "-f", "json", "-q"] + cmd)
    if p.returncode not in (0, 1):
        raise ToolFailure(f"bandit exit {p.returncode}: {p.stderr.strip()[-300:]}")
    try:
        d = json.loads(p.stdout)
        res = d["results"]
        if d["metrics"]["_totals"]["loc"] == 0:
            raise ToolFailure("bandit scanned zero lines (wrong path or everything excluded)")
    except Exception as e:
        raise ToolFailure(f"bandit output unreadable: {e}")
    out = []
    for r in res:
        sev = r["issue_severity"].lower()
        key = f'bandit:{r["test_id"]}:{r["filename"]}:{hashlib.sha1(r["code"].strip().encode(), usedforsecurity=False).hexdigest()[:10]}'
        out.append({"key": key, "severity": sev, "rule": r["test_id"], "file": r["filename"], "line": r["line_number"], "msg": r["issue_text"]})
    return out


def parse_pip_audit(cmd):
    p = run(["pip-audit", "-f", "json"] + cmd)
    if p.returncode not in (0, 1):
        raise ToolFailure(f"pip-audit exit {p.returncode}: {p.stderr.strip()[-300:]}")
    try:
        d = json.loads(p.stdout)
        deps = d["dependencies"]
    except Exception as e:
        raise ToolFailure(f"pip-audit output unreadable: {e}")
    out = []
    for dep in deps:
        for v in dep.get("vulns", []):
            # pip-audit gives no severity: every known vulnerability counts as high until triaged
            out.append({"key": f'pip-audit:{dep["name"]}:{v["id"]}', "severity": "high", "rule": v["id"], "file": dep["name"], "line": 1, "msg": f'{dep["name"]} {dep["version"]}: {v["id"]}'})
    return out


def parse_npm_audit(cmd):
    p = run(["npm", "audit", "--json"] + cmd)
    try:
        d = json.loads(p.stdout)
    except Exception as e:
        raise ToolFailure(f"npm audit output unreadable: {e}")
    if "error" in d or "vulnerabilities" not in d:
        raise ToolFailure("npm audit reported an error: " + json.dumps(d.get("error", d))[:300])
    out = []
    for name, v in d["vulnerabilities"].items():
        sev = {"critical": "critical", "high": "high", "moderate": "medium", "low": "low"}.get(v.get("severity"), "low")
        out.append({"key": f"npm:{name}:{v.get('severity')}", "severity": sev, "rule": name, "file": "package-lock.json", "line": 1,
                    "msg": f"{name} {v.get('range', '')} ({v.get('severity')})"})
    return out


def parse_cargo_audit(cmd):
    p = run(["cargo", "audit", "--json"] + cmd)
    if p.returncode not in (0, 1):
        raise ToolFailure(f"cargo audit exit {p.returncode}: {p.stderr.strip()[-300:]}")
    try:
        d = json.loads(p.stdout)
        lst = d["vulnerabilities"]["list"]
    except Exception as e:
        raise ToolFailure(f"cargo audit output unreadable: {e}")
    out = []
    for v in lst:
        a = v["advisory"]
        pkg = v.get("package", {}).get("name", a.get("package", "?"))
        # RustSec gives no severity: every vulnerability counts as high until triaged (warnings such as 'unmaintained' are not in this list)
        out.append({"key": f"cargo:{a['id']}:{pkg}", "severity": "high", "rule": a["id"], "file": pkg, "line": 1, "msg": f"{pkg}: {a.get('title', '')}"})
    return out


def sarif(findings, tool):
    lvl = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{
        "tool": {"driver": {"name": tool}},
        "results": [{"ruleId": f["rule"], "level": lvl.get(f["severity"], "note"), "message": {"text": f["msg"]},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["file"]}, "region": {"startLine": f["line"]}}}]} for f in findings]}]}


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("tool", choices=["bandit", "pip-audit", "npm-audit", "cargo-audit"])
    ap.add_argument("--baseline", default=BASELINE)
    ap.add_argument("--sarif")
    ap.add_argument("--update-baseline", action="store_true")
    i = argv.index("--") if "--" in argv else len(argv)
    a = ap.parse_args(argv[:i])
    rest = argv[i + 1:]
    try:
        findings = {"bandit": parse_bandit, "pip-audit": parse_pip_audit, "npm-audit": parse_npm_audit, "cargo-audit": parse_cargo_audit}[a.tool](rest)
    except ToolFailure as e:
        print(f"TOOL FAILURE ({a.tool}): {e}\nThis is NOT a clean result.")
        return 3
    if a.sarif:
        json.dump(sarif(findings, a.tool), open(a.sarif, "w"), indent=1)
    try:
        base = json.load(open(a.baseline))
    except FileNotFoundError:
        base = {}
    if a.update_baseline:
        base[a.tool] = sorted(f["key"] for f in findings if f["severity"] in ("high", "critical"))
        json.dump(base, open(a.baseline, "w"), indent=1)
        print(f"baseline for {a.tool}: {len(base[a.tool])} accepted findings")
        return 0
    known = set(base.get(a.tool, []))
    new = [f for f in findings if f["severity"] in ("high", "critical") and f["key"] not in known]
    print(f"{a.tool}: {len(findings)} findings, {len(new)} new high/critical, {len(known)} baselined")
    for f in new:
        print(f'  NEW {f["severity"]} {f["rule"]} {f["file"]}:{f["line"]} {f["msg"]}')
    return 1 if new else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
