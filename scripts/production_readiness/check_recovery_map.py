#!/usr/bin/env python3
"""WI-DR-01: the recovery map must cover every store group in the data catalog and never publish an RPO/RTO number."""
import os, re, sys
import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
NEED = ("role", "holds", "backup_today", "rebuild_from", "loss_effect", "rpo", "rto")
OK_TARGET = re.compile(r"^(unmeasured|n/a)$")


def check(cat, rmap):
    errs = []
    groups = rmap.get("groups", {})
    want = set(cat.get("stores", {})) | {k for k in ("topics", "object_store", "files") if cat.get(k)}
    for g in sorted(want):
        if g not in groups:
            errs.append(f"catalog group {g} has no recovery entry")
    for g, e in groups.items():
        for k in NEED:
            if k not in e:
                errs.append(f"{g}: missing {k}")
        for k in ("rpo", "rto"):
            if k in e and not OK_TARGET.match(str(e[k])):
                errs.append(f"{g}: {k} is '{e[k]}' - a number may only be written after a measured drill (change this check with the evidence)")
    if not rmap.get("order"):
        errs.append("no recovery order")
    return errs


if __name__ == "__main__":
    cat = yaml.safe_load(open(os.path.join(ROOT, "docs/production_readiness/data_catalog.yml")))
    rmap = yaml.safe_load(open(os.path.join(ROOT, "docs/production_readiness/recovery_map.yml")))
    errs = check(cat, rmap)
    for e in errs:
        print("ERROR", e)
    print(f"{len(rmap['groups'])} groups, {len(errs)} errors")
    sys.exit(1 if errs else 0)
