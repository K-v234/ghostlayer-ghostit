#!/usr/bin/env python3
"""Fails if an alert rule uid in observability/grafana/provisioning/alerting has no row in docs/runbooks/README.md, or the README lists a uid that no rule has."""
import glob, os, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
uids = set()
for p in glob.glob(os.path.join(ROOT, "observability/grafana/provisioning/alerting/*.yml")):
    text = open(p).read().split("deleteRules")[0]   # delete entries remove old rules; they are not rules
    uids |= set(re.findall(r'"?uid"?\s*:\s*"?(ghostit-[a-z0-9-]+)', text))
uids -= {"ghostit-ops-webhook"}
readme = open(os.path.join(ROOT, "docs/runbooks/README.md")).read()
listed = set(re.findall(r"^\| (ghostit-[a-z0-9-]+) \|", readme, re.M))
missing, extra = sorted(uids - listed), sorted(listed - uids)
for u in missing: print("no runbook row for alert:", u)
for u in extra: print("runbook row without a rule:", u)
files = set(re.findall(r"\| ([a-z-]+\.md) \|\n", readme + "\n")) | set(re.findall(r"\| ([a-z-]+\.md) \|$", readme, re.M))
for f in sorted(files):
    if not os.path.exists(os.path.join(ROOT, "docs/runbooks", f)): print("missing runbook file:", f); missing.append(f)
rows = dict(re.findall(r"^\| (ghostit-[a-z0-9-]+) \|.*\| ([a-z-]+\.md) \|$", readme, re.M))
for p in glob.glob(os.path.join(ROOT, "observability/grafana/provisioning/alerting/*.yml")):
    cur = None
    for line in open(p).read().split("deleteRules")[0].splitlines():
        m = re.search(r'"?uid"?\s*:\s*"?(ghostit-[a-z0-9-]+)', line)
        if m: cur = m.group(1)
        if re.match(r'\s*"?summary"?\s*:', line) and cur in rows and "docs/runbooks/" + rows[cur] not in line:
            print("summary of %s does not point to docs/runbooks/%s" % (cur, rows[cur])); missing.append(cur)
print("alert rules: %d, runbook rows: %d" % (len(uids), len(listed)))
sys.exit(1 if missing or extra else 0)
