#!/usr/bin/env python3
"""Reachability from the real service entrypoints: which Python modules can a running service import (directly or through other modules)?
Static and deliberately generous (a module is 'reached' when any reached file imports a name equal to its file stem, or names its path in a string), so
'unreached' means: nothing a service starts refers to it by import or by path. Read-only. Entry points are the commands in the compose files and Dockerfiles."""
import ast, collections, os, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ENTRY = ["detection/engine.py", "lanes/ransomware_lane.py", "lanes/storage_lane.py", "lanes/alert_enricher.py", "lanes/archive_writer.py",
         "lanes/raw_archive_writer.py", "lanes/deception_relay.py", "gcrf/service.py", "control/service.py", "dashboard/api/server.py", "fl/service.py",
         "deception/canary/server.py", "deception/honeypots/ssh_honeypot.py", "pipeline/server_v2.py", "causal-engine/ensemble.py"]
SKIP = ("node_modules", "/target/", "/.git/", "__pycache__", "/migration-poc/", "/testdata/")


def is_test(p):
    b = os.path.basename(p)
    return b.startswith("test_") or b.endswith("_test.py") or "/tests/" in p or b == "conftest.py"


def files():
    out = []
    for d, _, fs in os.walk(ROOT):
        if any(s in d + "/" for s in SKIP):
            continue
        for f in fs:
            if f.endswith(".py"):
                out.append(os.path.relpath(os.path.join(d, f), ROOT))
    return out


def refs(path):
    try:
        src = open(os.path.join(ROOT, path), encoding="utf-8", errors="replace").read()
        tree = ast.parse(src)
    except Exception:
        return set(), set()
    names, strs = set(), set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                names.update(a.name.split("."))
        elif isinstance(n, ast.ImportFrom):
            if n.module:
                names.update(n.module.split("."))
            for a in n.names:
                names.add(a.name)
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and ".py" in n.value and len(n.value) < 200:
            strs.add(os.path.basename(n.value.strip().split()[0]).replace(".py", ""))
    return names, strs


def main():
    allf = files()
    stem = collections.defaultdict(list)
    for f in allf:
        s = os.path.splitext(os.path.basename(f))[0]
        stem[s].append(f)
        if s == "__init__":
            stem[os.path.basename(os.path.dirname(f))].append(f)
    seen, queue = set(), [e for e in ENTRY if e in allf]
    missing = [e for e in ENTRY if e not in allf]
    while queue:
        f = queue.pop()
        if f in seen:
            continue
        seen.add(f)
        names, strs = refs(f)
        for n in names | strs:
            for g in stem.get(n, []):
                if g not in seen and not is_test(g):
                    queue.append(g)
    by = collections.defaultdict(lambda: [0, 0, 0, 0])      # files, reached, lines, lines_unreached
    un = collections.defaultdict(list)
    for f in allf:
        if is_test(f):
            continue
        d = f.split("/")[0]
        n = sum(1 for _ in open(os.path.join(ROOT, f), errors="replace"))
        by[d][0] += 1; by[d][2] += n
        if f in seen:
            by[d][1] += 1
        else:
            by[d][3] += n; un[d].append((n, f))
    print("entry points not found:", missing or "none")
    print("%-18s %6s %8s %8s %12s" % ("directory", "files", "reached", "lines", "lines unreached"))
    for d in sorted(by, key=lambda x: -by[x][3]):
        a = by[d]
        print("%-18s %6d %8d %8d %12d" % (d, a[0], a[1], a[2], a[3]))
    if "--list" in sys.argv:
        for d in sorted(un):
            print("\n== not reached in", d)
            for n, f in sorted(un[d], reverse=True)[:60]:
                print("  %5d %s" % (n, f))


if __name__ == "__main__":
    main()
