"""Operator CLI for the quantum-ready trust layer:  python -m trust.cli --dir /etc/ghostit/trust <command>
  init-root            generate the root key, sealed with a passphrase you type (keep root.sealed OFFLINE after publishing)
  init-signer          generate a signing key, sealed with its own passphrase
  publish [--grace-s N] sign the policy with the root: the current signer becomes active, other active signers retire for N seconds
  revoke KEY_ID        mark a key revoked and re-sign the policy
  sign FILE            write FILE.trust.sig (hybrid Ed25519 + ML-DSA-65) with the signer key
  verify FILE          check FILE against its .trust.sig, the signed policy and the pinned root
Passphrases are read with getpass, never from arguments."""
import argparse
import getpass
import json
import os
import sys
import time

from trust import keystore, pqtrust as t


def _pass(env, prompt, confirm=False):
    v = os.environ.get(env)                     # test hook only; operators type the passphrase
    if v:
        return v
    p = getpass.getpass(prompt)
    if confirm and getpass.getpass("again: ") != p:
        sys.exit("passphrases differ")
    return p


def _write(path, obj):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(obj, f, indent=1)


def _read(path):
    with open(path) as f:
        return json.load(f)


def _gen(d, name, passenv):
    sealed_path = os.path.join(d, name + ".sealed")
    if os.path.exists(sealed_path):
        sys.exit("%s already exists; refusing to overwrite a key" % sealed_path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    kp = t.KeyPair.generate()
    keystore.save(sealed_path, keystore.seal(kp.secret_blob(), _pass(passenv, "%s passphrase (12+ chars): " % name, True), name))
    _write(os.path.join(d, name + ".pub.json"), {"key_id": kp.key_id, "entry": kp.public_entry()})
    print("%s key %s created (sealed: %s)" % (name, kp.key_id, sealed_path))
    return kp.key_id


def _unseal(d, name, passenv):
    kp = t.KeyPair.from_secret_blob(keystore.unseal(keystore.load(os.path.join(d, name + ".sealed")), _pass(passenv, "%s passphrase: " % name)))
    if kp.key_id != _read(os.path.join(d, name + ".pub.json"))["key_id"]:
        sys.exit("sealed key does not match its public record")
    return kp


def _policy(d):
    return t.load_policy(_read(os.path.join(d, "policy.json")), _read(os.path.join(d, "root.pub.json"))["entry"])


def _publish_policy(d, keys, allowed, require_hybrid, version):
    root = _unseal(d, "root", "GHOST_TRUST_PASS_ROOT")
    _write(os.path.join(d, "policy.json"), t.make_policy(root, keys, allowed, require_hybrid, version))


def cmd_publish(d, grace_s=86400, now=None):
    now = time.time() if now is None else now
    sig = _read(os.path.join(d, "signer.pub.json"))
    sid, keys, allowed, req, ver = sig["key_id"], {}, (t.HYBRID,), True, 1
    if os.path.exists(os.path.join(d, "policy.json")):
        p = _policy(d)
        keys, allowed, req, ver = p["keys"], p["allowed_algs"], p["require_hybrid"], p["version"] + 1
        for k, v in keys.items():
            if k != sid and v["status"] == "active":
                v.update(status="retired", not_after=now + grace_s)
    keys[sid] = sig["entry"]
    _publish_policy(d, keys, allowed, req, ver)
    print("policy version %d published; active signer %s" % (ver, sid))


def cmd_revoke(d, kid):
    p = _policy(d)
    if kid not in p["keys"]:
        sys.exit("unknown key id")
    q = t.revoke(p, kid)
    _publish_policy(d, q["keys"], q["allowed_algs"], q["require_hybrid"], q["version"])
    print("key %s revoked; policy version %d" % (kid, q["version"]))


def cmd_sign(d, path):
    kp = _unseal(d, "signer", "GHOST_TRUST_PASS_SIGNER")
    with open(path, "rb") as f:
        _write(path + ".trust.sig", t.sign(f.read(), kp))
    print("signed %s with key %s" % (path, kp.key_id))


def cmd_verify(d, path):
    t0 = time.time()
    with open(path, "rb") as f:
        data = f.read()
    r = t.verify(data, _read(path + ".trust.sig"), _policy(d))
    print("VERIFIED %s: %s key %s (%s) in %.0f ms" % (path, r["alg"], r["key_id"], r["status"], (time.time() - t0) * 1000))
    return r


def cmd_seal_file(src, dst):
    with open(src, "rb") as f:
        data = f.read()
    if os.environ.get("GHOST_TRUST_HSM_MODULE"):
        from trust import hsm as _hsm
        keystore.save(dst, keystore.seal_hsm(data, _hsm.Hsm.from_env(), os.path.basename(dst)))
        print("sealed %s -> %s (data key wrapped by the HSM token)" % (src, dst))
        return
    keystore.save(dst, keystore.seal(data, _pass("GHOST_TRUST_PASS_FILE", "passphrase for %s (12+ chars): " % os.path.basename(dst), True), os.path.basename(dst)))
    print("sealed %s -> %s" % (src, dst))


def cmd_unseal_file(src, dst):
    sealed = keystore.load(src)
    if keystore.is_hsm(sealed):
        from trust import hsm as _hsm
        h = _hsm.Hsm.from_env()
        h.key_label = sealed.get("kek", h.key_label)
        data = keystore.unseal_hsm(sealed, h)
    else:
        data = keystore.unseal(sealed, _pass("GHOST_TRUST_PASS_FILE", "passphrase for %s: " % os.path.basename(src)))
    fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    print("unsealed %s -> %s (keep it on tmpfs)" % (src, dst))


def cmd_hsm_init():
    from trust import hsm as _hsm
    _hsm.Hsm.from_env().create_kek()
    print("created a non-extractable AES-256 key on the token")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="trust.cli", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dir", default="/etc/ghostit/trust")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-root"); sub.add_parser("init-signer")
    sub.add_parser("publish").add_argument("--grace-s", type=int, default=86400)
    sub.add_parser("revoke").add_argument("key_id")
    sub.add_parser("sign").add_argument("file")
    sub.add_parser("verify").add_argument("file")
    sub.add_parser("hsm-init")
    for nm in ("seal-file", "unseal-file"):
        q = sub.add_parser(nm); q.add_argument("src"); q.add_argument("dst")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "init-root":
            _gen(a.dir, "root", "GHOST_TRUST_PASS_ROOT")
        elif a.cmd == "init-signer":
            _gen(a.dir, "signer", "GHOST_TRUST_PASS_SIGNER")
        elif a.cmd == "publish":
            cmd_publish(a.dir, a.grace_s)
        elif a.cmd == "revoke":
            cmd_revoke(a.dir, a.key_id)
        elif a.cmd == "sign":
            cmd_sign(a.dir, a.file)
        elif a.cmd == "seal-file":
            cmd_seal_file(a.src, a.dst)
        elif a.cmd == "unseal-file":
            cmd_unseal_file(a.src, a.dst)
        elif a.cmd == "hsm-init":
            cmd_hsm_init()
        else:
            cmd_verify(a.dir, a.file)
    except (t.TrustError, keystore.SealError) as e:
        print("REFUSED: %s" % e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
