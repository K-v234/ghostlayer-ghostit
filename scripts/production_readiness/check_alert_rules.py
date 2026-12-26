#!/usr/bin/env python3
"""WI-PL-04: every alert rule must name a runbook file that exists and a job that prometheus.yml scrapes."""
import os, re, sys
import yaml
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))


def check(root):
    errs = []
    rules = yaml.safe_load(open(os.path.join(root, "observability/alerts.yml")))
    prom = yaml.safe_load(open(os.path.join(root, "observability/prometheus.yml")))
    jobs = {j["job_name"] for j in prom["scrape_configs"]}
    if "/etc/prometheus/alerts.yml" not in (prom.get("rule_files") or []):
        errs.append("prometheus.yml does not load alerts.yml")
    n = 0
    for g in rules["groups"]:
        for r in g["rules"]:
            n += 1
            rb = (r.get("annotations") or {}).get("runbook", "")
            if not rb or not os.path.exists(os.path.join(root, rb)):
                errs.append(f"{r['alert']}: runbook '{rb}' missing")
            for j in re.findall(r'job="([^"]+)"', r["expr"]):
                if j not in jobs:
                    errs.append(f"{r['alert']}: job {j} is not scraped")
    return errs, n


if __name__ == "__main__":
    e, n = check(ROOT)
    for x in e:
        print("ERROR", x)
    print(f"{n} alert rules, {len(e)} errors")
    sys.exit(1 if e else 0)
