#!/usr/bin/env python3
"""Age-based pruning of the Parquet raw archive (<root>/YYYY/MM/DD/...).

Dry run by default: lists the day folders older than --days with their size. --apply deletes them.
Only folders named YYYY/MM/DD under the root are considered; the alerts folder, symbolic links and anything else
are never touched. A day exactly --days old is kept, and --days below MIN_DAYS is refused.
--require-replicated STATE_DIR: a day is selected only if every hour folder that holds data has a replication marker
(written by archive_replicate.py) whose file count still matches the folder; anything else is skipped and reported.
"""
import argparse
import datetime
import json
import os
import shutil
import sys

MIN_DAYS = 2


def _is_dir(p):
    return os.path.isdir(p) and not os.path.islink(p)


def day_dirs(root):
    out = []
    for y in sorted(os.listdir(root)):
        yp = os.path.join(root, y)
        if not (len(y) == 4 and y.isdigit() and _is_dir(yp)):
            continue
        for m in sorted(os.listdir(yp)):
            mp = os.path.join(yp, m)
            if not (len(m) == 2 and m.isdigit() and _is_dir(mp)):
                continue
            for d in sorted(os.listdir(mp)):
                dp = os.path.join(mp, d)
                if not (len(d) == 2 and d.isdigit() and _is_dir(dp)):
                    continue
                try:
                    out.append((datetime.date(int(y), int(m), int(d)), dp))
                except ValueError:
                    continue
    return out


def tree_size(p):
    n = 0
    for dp, _dn, fn in os.walk(p):
        for f in fn:
            try:
                n += os.lstat(os.path.join(dp, f)).st_size
            except OSError:
                pass
    return n


def select(root, days, today=None):
    today = today or datetime.datetime.now(datetime.timezone.utc).date()
    cutoff = today - datetime.timedelta(days=days)
    return [(d, p) for d, p in day_dirs(root) if d < cutoff]


def hour_status(root, state, day_path):
    """(hour folders with data, how many of them are not fully replicated). A stray entry in the day folder counts as not replicated."""
    total = missing = 0
    for h in sorted(os.listdir(day_path)):
        hp = os.path.join(day_path, h)
        if not (len(h) == 2 and h.isdigit() and _is_dir(hp)):
            total += 1
            missing += 1
            continue
        names = os.listdir(hp)
        pq = [n for n in names if n.endswith(".parquet")]
        tmp = any(n.endswith(".tmp") for n in names)
        if not pq and not tmp:
            continue
        total += 1
        ok = False
        try:
            with open(os.path.join(state, os.path.relpath(hp, root) + ".json")) as f:
                ok = json.load(f).get("files") == len(pq) and not tmp
        except (OSError, ValueError):
            ok = False
        if not ok:
            missing += 1
    return total, missing


def prune(root, days, apply=False, today=None, out=print, state=None):
    if days < MIN_DAYS:
        raise ValueError("--days must be at least %d" % MIN_DAYS)
    real_root = os.path.realpath(root)
    chosen = select(root, days, today)
    if state is not None:
        kept = []
        for d, p in chosen:
            total_h, missing = hour_status(root, state, p)
            if missing:
                out("%s  SKIPPED: %d of %d hour folder(s) not (fully) replicated" % (d, missing, total_h))
            else:
                kept.append((d, p))
        chosen = kept
    total = 0
    for d, p in chosen:
        sz = tree_size(p)
        total += sz
        out("%s  %8.2f GiB  %s" % (d, sz / 2 ** 30, "DELETE" if apply else "would delete"))
        if apply:
            if not os.path.realpath(p).startswith(real_root + os.sep):
                raise RuntimeError("refusing to delete outside the root: %s" % p)
            shutil.rmtree(p)
            for parent in (os.path.dirname(p), os.path.dirname(os.path.dirname(p))):
                try:
                    os.rmdir(parent)
                except OSError:
                    break
    out("%d day folder(s), %.2f GiB %s" % (len(chosen), total / 2 ** 30, "deleted" if apply else "(dry run: nothing deleted)"))
    return chosen, total


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default="/data/parquet")
    ap.add_argument("--days", type=int, required=True, help="keep this many days (older day folders are selected)")
    ap.add_argument("--apply", action="store_true", help="really delete (default: dry run)")
    ap.add_argument("--require-replicated", metavar="STATE_DIR", default=None, help="only delete days whose hour folders are all replicated")
    a = ap.parse_args(argv)
    try:
        prune(a.root, a.days, a.apply, state=a.require_replicated)
    except ValueError as e:
        print("error:", e, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
