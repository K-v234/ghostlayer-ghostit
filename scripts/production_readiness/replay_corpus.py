#!/usr/bin/env python3
"""WI-DL-09: integrity-protected replay corpus.
  build   regenerate testdata/replay/windows_collector_v1.jsonl and MANIFEST.json (only for an intended corpus change)
  verify  check the sha256 of every corpus file against the manifest and recompute the expected ids from the files themselves;
          exit 1 on any difference. Run by CI and by the sidecar test's setup.
The corpus is what the Windows collector writes to the sidecar (one JSON object per line, `src` = "<collector start ms>.<counter>")
plus the awkward cases: a replayed line (same src twice), a line with no src, an empty src, a bad line, a summary made at the sidecar."""
import hashlib, json, os, sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
D = os.path.join(ROOT, "testdata", "replay")
FILES = ["windows_collector_v1.jsonl"]
T0 = 1790000000000000000


def lines():
    out = []
    for i in range(1, 121):
        ty = ["process_exec", "file_write", "net_connect", "process_exit"][i % 4]
        out.append(json.dumps({"ts": T0 + i, "src": "1790000000000.%d" % i, "type": ty, "pid": 4000 + i, "ppid": 4, "comm": "app%d.exe" % (i % 7),
                               "priority": "medium", "machine_id": "WIN1"}, sort_keys=True))
    out.append(out[9])                                                   # replay: the same line again (same src)
    out.append(out[40])
    out.append(json.dumps({"ts": T0 + 500, "type": "process_exec", "pid": 1, "comm": "old-collector.exe"}))          # no src: an old collector
    out.append(json.dumps({"ts": T0 + 501, "src": "", "type": "process_exec", "pid": 2, "comm": "empty-src.exe"}))   # empty src
    out.append("{not json")                                                                                           # damaged line
    out.append(json.dumps({"ts": T0 + 502, "src": "1790000000000.200", "type": "telemetry_loss", "priority": "critical", "comm": "ghost-collector", "pid": 9}))
    return out


def expected(text):
    keyed, unkeyed, bad, total = [], 0, 0, 0
    for ln in text.splitlines():
        if not ln.strip():
            continue
        total += 1
        try:
            o = json.loads(ln)
        except ValueError:
            bad += 1
            continue
        s = o.get("src")
        if isinstance(s, str) and s:
            keyed.append("etw." + s)
        else:
            unkeyed += 1
    return {"lines": total, "damaged": bad, "stored": total - bad, "keyed_ids": keyed, "distinct_keyed_ids": len(set(keyed)), "unkeyed": unkeyed}


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def build():
    os.makedirs(D, exist_ok=True)
    p = os.path.join(D, FILES[0])
    open(p, "w", newline="\n").write("\n".join(lines()) + "\n")
    man = {"files": {FILES[0]: sha(p)}, "expected": {FILES[0]: expected(open(p).read())}}
    json.dump(man, open(os.path.join(D, "MANIFEST.json"), "w"), indent=1, sort_keys=True)
    print("built", man["expected"][FILES[0]]["lines"], "lines")


def verify():
    man = json.load(open(os.path.join(D, "MANIFEST.json")))
    bad = 0
    for f, h in man["files"].items():
        p = os.path.join(D, f)
        if not os.path.exists(p) or sha(p) != h:
            print("HASH MISMATCH", f); bad += 1
            continue
        if expected(open(p).read()) != man["expected"][f]:
            print("EXPECTED IDS DO NOT MATCH THE FILE", f); bad += 1
    print("corpus ok" if not bad else "corpus FAILED")
    return 1 if bad else 0


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else "verify"
    if cmd == "build":
        build()
    else:
        sys.exit(verify())
