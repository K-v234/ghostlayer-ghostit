"""Tamper evidence for the native payload store (Ghost Event Contract v1, integrity).

Every native file the writer finishes gets one line in `<native_dir>/.chain/manifest.jsonl`:
    {"seq": n, "file": "<path relative to native_dir>", "sha256": "<file hash>", "prev": "<previous chain hash>", "chain": "<this chain hash>"}
with chain = sha256(prev ":" seq ":" file ":" sha256). Changing, removing or reordering a line, or changing a listed file, shows up in `verify`.

What it does NOT do (stated plainly): it cannot detect that the LAST lines of the manifest were cut off, or that the whole manifest was replaced by
another valid chain, unless the latest chain hash (`head`) was copied somewhere else; the writer publishes it in its stats so an operator can
anchor it. It says nothing about events the agent never sent, and it is not a signature (no key): someone who can rewrite the manifest and the
files together can make a new consistent chain. Files deleted by retention show up as `missing`, which is expected for old hours.
Off unless the writer is given `native_chain=True` (GHOST_NATIVE_CHAIN=1).

Command line:  python3 native_chain.py verify /data/native   (prints counts; exit 0 only when the chain is intact and no listed file changed)"""
import hashlib
import json
import os
import sys

GENESIS = "0" * 64
MANIFEST = os.path.join(".chain", "manifest.jsonl")


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def link(prev, seq, rel, sha):
    return hashlib.sha256(("%s:%d:%s:%s" % (prev, seq, rel, sha)).encode("utf-8")).hexdigest()


def _last_line(path):
    try:
        size = os.path.getsize(path)
        if size == 0:
            return None
        with open(path, "rb") as fh:
            fh.seek(max(0, size - 8192))
            data = fh.read()
    except OSError:
        return None
    lines = [ln for ln in data.split(b"\n") if ln.strip()]
    return lines[-1].decode("utf-8", "replace") if lines else None


class Chain:
    """Appends links. `restart` marks a line that starts a new segment because the previous tail could not be read (shown by verify)."""

    def __init__(self, native_dir):
        self.dir = native_dir
        self.path = os.path.join(native_dir, MANIFEST)
        self.seq, self.prev, self.restart = 0, GENESIS, False
        last = _last_line(self.path)
        if last is not None:
            try:
                d = json.loads(last)
                self.seq, self.prev = int(d["seq"]) + 1, str(d["chain"])
            except (ValueError, KeyError, TypeError):
                self.restart = True          # unreadable tail: start a visible new segment, never silently continue

    @property
    def head(self):
        return self.prev

    def append(self, file_path):
        rel = os.path.relpath(file_path, self.dir)
        sha = file_sha256(file_path)
        chain = link(self.prev, self.seq, rel, sha)
        rec = {"seq": self.seq, "file": rel, "sha256": sha, "prev": self.prev, "chain": chain}
        if self.restart:
            rec["restart"] = True
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(self.path, "ab") as fh:
            fh.write((json.dumps(rec, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8"))
            fh.flush()
            os.fsync(fh.fileno())
        self.seq, self.prev, self.restart = self.seq + 1, chain, False
        return chain


def verify(native_dir):
    """Counts only; never raises. `ok` means the chain is intact and no listed file that still exists has changed."""
    out = {"entries": 0, "chain_breaks": 0, "segments": 0, "files_ok": 0, "files_changed": 0, "files_missing": 0,
           "unlisted": 0, "unreadable_lines": 0, "head": None, "ok": False}
    path = os.path.join(native_dir, MANIFEST)
    listed, prev, expect = set(), None, 0
    try:
        with open(path, "rb") as fh:
            for raw in fh:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    d = json.loads(raw)
                    seq, rel, sha, p, chain = int(d["seq"]), str(d["file"]), str(d["sha256"]), str(d["prev"]), str(d["chain"])
                except (ValueError, KeyError, TypeError):
                    out["unreadable_lines"] += 1
                    continue
                out["entries"] += 1
                start = prev is None or d.get("restart") is True
                if start:
                    out["segments"] += 1
                elif p != prev or seq != expect:
                    out["chain_breaks"] += 1
                if chain != link(p, seq, rel, sha):
                    out["chain_breaks"] += 1
                prev, expect = chain, seq + 1
                out["head"] = chain
                listed.add(rel)
                full = os.path.join(native_dir, rel)
                if not os.path.isfile(full):
                    out["files_missing"] += 1
                elif file_sha256(full) == sha:
                    out["files_ok"] += 1
                else:
                    out["files_changed"] += 1
    except OSError:
        return out
    for root, dirs, files in os.walk(native_dir):
        dirs[:] = [x for x in dirs if x != ".chain"]
        for f in files:
            if f.startswith("native_") and f.endswith(".jsonl.gz") and os.path.relpath(os.path.join(root, f), native_dir) not in listed:
                out["unlisted"] += 1
    out["ok"] = out["entries"] > 0 and out["chain_breaks"] == 0 and out["files_changed"] == 0 and out["unreadable_lines"] == 0
    return out


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "verify":
        r = verify(sys.argv[2])
        print(json.dumps(r, sort_keys=True))
        sys.exit(0 if r["ok"] else 1)
    print("usage: native_chain.py verify <native_dir>")
    sys.exit(2)
