#!/usr/bin/env python3
"""WI-PR-01: every table that the code creates must be in docs/production_readiness/data_catalog.yml, and a stated tenant_key must be a real column."""
import glob, os, re, sys
import yaml

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SOURCES = ["db/migrations/*.sql", "db/ch_migrations/*.sql", "causal-engine/*.py", "pipeline/server.py", "pipeline/storage/db.py"]
SKIP = re.compile(r"(^|/)test_")
REQUIRED = ("purpose", "tenant_key", "sensitivity", "retention", "erasure")


def tables(root):
    found = {}
    for pat in SOURCES:
        for f in sorted(glob.glob(os.path.join(root, pat))):
            if SKIP.search(f):
                continue
            s = open(f, encoding="utf-8", errors="replace").read()
            for m in re.finditer(r"CREATE TABLE(?: IF NOT EXISTS)?\s+(\w+)\s*\((.*?)\n\s*\)", s, re.S | re.I):
                name = m.group(1)
                if name == "schema_migrations" and name in found:
                    continue
                cols = set()
                for l in m.group(2).split("\n"):
                    l = l.strip()
                    if l and not re.match(r"(--|PRIMARY|UNIQUE|FOREIGN|CHECK|CONSTRAINT|\))", l, re.I):
                        cols.add(l.split()[0].strip(",").strip('"'))
                found.setdefault(name, set()).update(cols)
    return found


def check(root, catalog):
    errs = []
    cat = {}
    for group, items in catalog.get("stores", {}).items():
        for name, e in items.items():
            cat[name] = (group, e)
            for k in REQUIRED:
                if k not in e:
                    errs.append(f"{group}.{name}: missing {k}")
            if e.get("tenant_key") == "none" and not e.get("tenant_note"):
                errs.append(f"{group}.{name}: tenant_key none needs a tenant_note")
    found = tables(root)
    for name, cols in found.items():
        if name not in cat:
            errs.append(f"table {name} is created in code but not in the catalog")
            continue
        tk = cat[name][1].get("tenant_key")
        if tk not in ("none", None) and tk not in cols:
            errs.append(f"{name}: tenant_key {tk} is not a column ({sorted(cols)})")
        if tk == "none" and "tenant_id" in cols:
            errs.append(f"{name}: has a tenant_id column but the catalog says none")
    for name in cat:
        if name not in found and name not in ("events", "schema_migrations") and cat[name][0] != "legacy_pipeline":
            errs.append(f"catalog lists {name} but no code creates it")
    return errs


if __name__ == "__main__":
    cat = yaml.safe_load(open(os.path.join(ROOT, "docs/production_readiness/data_catalog.yml")))
    errs = check(ROOT, cat)
    for e in errs:
        print("ERROR", e)
    n = sum(len(v) for v in cat["stores"].values())
    print(f"{n} stores catalogued, {len(errs)} errors")
    sys.exit(1 if errs else 0)
