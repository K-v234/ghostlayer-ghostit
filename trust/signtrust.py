"""sign-trust: bump "_serial" in the command trust file, then sign it with the existing signer path.

    python3 -m trust.signtrust <trust dir> <trust file> [--serial N]

The serial lives inside the signed bytes. The agent refuses a file whose serial is below the highest it has accepted.
"""
import json
import os
import sys


def bump_serial(raw, serial=None):
    """Return the trust file bytes with "_serial" set: current+1, or an explicit N that must be higher than the current."""
    obj = json.loads(raw)
    if not isinstance(obj, dict):
        raise ValueError("trust file must be a JSON object")
    cur = obj.get("_serial", 0)
    if isinstance(cur, bool) or not isinstance(cur, int) or cur < 0:
        raise ValueError("existing _serial must be a non-negative integer")
    new = cur + 1 if serial is None else serial
    if isinstance(new, bool) or not isinstance(new, int) or new <= cur:
        raise ValueError("new serial %r must be an integer above the current %d" % (new, cur))
    rest = {k: v for k, v in obj.items() if k != "_serial"}
    out = {"_serial": new}
    out.update(rest)
    return (json.dumps(out, indent=2) + "\n").encode()


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(prog="sign-trust")
    ap.add_argument("dir")
    ap.add_argument("file")
    ap.add_argument("--serial", type=int, default=None)
    a = ap.parse_args(argv)
    from trust import cli, keystore, pqtrust
    with open(a.file, "rb") as f:
        orig = f.read()
    try:
        new = bump_serial(orig, a.serial)
    except ValueError as e:
        print("REFUSED: %s" % e)
        return 1
    tmp = a.file + ".new"
    with open(tmp, "wb") as f:
        f.write(new)
    os.replace(tmp, a.file)
    try:
        cli.cmd_sign(a.dir, a.file)
    except (pqtrust.TrustError, keystore.SealError) as e:
        with open(a.file, "wb") as f:
            f.write(orig)
        print("REFUSED: %s (file restored)" % e)
        return 1
    print("serial now %d" % json.loads(new)["_serial"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
