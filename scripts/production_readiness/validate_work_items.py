#!/usr/bin/env python3
"""Checks docs/production_readiness/WORK_ITEMS.yml: unique ids, known dependencies, no cycle, a dependency never sits in a later phase,
and every capability-matrix status/evidence word is allowed. Exit 1 on any problem."""
import os, sys, yaml
root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
d = yaml.safe_load(open(os.path.join(root, "docs/production_readiness/WORK_ITEMS.yml")))
items = {i["id"]: i for i in d["items"]}
bad = []
if len(items) != len(d["items"]): bad.append("duplicate id")
for i in items.values():
    for dep in i["depends_on"]:
        if dep not in items: bad.append(f"{i['id']} depends on unknown {dep}")
        elif items[dep]["phase"] > i["phase"]: bad.append(f"{i['id']} (phase {i['phase']}) depends on later phase {dep}")
    for k in ("test_command", "acceptance", "evidence_path", "severity"):
        if not i.get(k): bad.append(f"{i['id']} missing {k}")
seen, stack = set(), set()
def visit(n):
    if n in stack: bad.append(f"cycle at {n}"); return
    if n in seen: return
    stack.add(n)
    for dep in items[n]["depends_on"]:
        if dep in items: visit(dep)
    stack.discard(n); seen.add(n)
for n in items: visit(n)
cap = yaml.safe_load(open(os.path.join(root, "docs/production_readiness/CAPABILITY_MATRIX.yml")))
S = {"live", "tested", "simulation", "built-not-wired", "not-built", "retired"}
E = {"implemented", "unit-tested", "integration-tested", "lab-verified", "independent-environment-verified", "customer-proven"}
for c in cap["capabilities"]:
    if c["status"] not in S: bad.append(f"{c['id']} bad status {c['status']}")
    if c["evidence"] not in E: bad.append(f"{c['id']} bad evidence {c['evidence']}")
print(f"{len(items)} work items, {len(cap['capabilities'])} capabilities,", "PROBLEMS:" if bad else "valid")
for b in bad: print(" -", b)
sys.exit(1 if bad else 0)
