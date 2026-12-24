"""DET-10: a pickled model is code. Before it is loaded its HMAC-SHA256 tag (`<model>.hmac`) must match, using a key that lives
OUTSIDE the model directory (GHOST_MODEL_HMAC_KEY_FILE, default ~/.ghostit/model_hmac.key, created 0600 on first use).
This stops a model file that was dropped or modified through a data-directory write (a bad upload, a path bug, another tenant's volume).
It does not stop someone who can already read the key and write the file as the same user: that needs a real signing key off the host.
Adopt an existing model once:  python -m detection.behavioral.model_integrity sign /path/to/isolation_forest.pkl
GHOST_MODEL_ALLOW_UNSIGNED=1 loads an untagged model with a warning (transition only)."""
import hashlib
import hmac
import logging
import os
import sys

log = logging.getLogger(__name__)


def key_path():
    return os.environ.get("GHOST_MODEL_HMAC_KEY_FILE") or os.path.expanduser("~/.ghostit/model_hmac.key")


def _key(create):
    p = key_path()
    try:
        with open(p, "rb") as f:
            k = f.read().strip()
        if len(k) >= 32:
            return k
        raise ValueError("model HMAC key file %s is shorter than 32 bytes" % p)
    except FileNotFoundError:
        if not create:
            return None
    os.makedirs(os.path.dirname(p) or ".", exist_ok=True)
    k = os.urandom(32).hex().encode()
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(k)
    return k


def _mac(key, path):
    h = hmac.new(key, digestmod=hashlib.sha256)
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sign(path):
    """Write `<path>.hmac` for the file as it is now (atomically)."""
    tag = _mac(_key(True), path)
    tmp = path + ".hmac.tmp"
    with open(tmp, "w") as f:
        f.write(tag + "\n")
    os.replace(tmp, path + ".hmac")


def verify(path):
    """True only when the tag exists and matches. Never raises for a missing or unreadable tag or key."""
    try:
        key = _key(False)
        if key is None:
            return False
        with open(path + ".hmac") as f:
            want = f.read().strip()
        return hmac.compare_digest(want, _mac(key, path))
    except (OSError, ValueError):
        return False


def allowed_to_load(path):
    """The decision used before unpickling. Logs the reason when it says no."""
    if verify(path):
        return True
    if os.environ.get("GHOST_MODEL_ALLOW_UNSIGNED") == "1":
        log.warning("model %s has no valid integrity tag; loading anyway because GHOST_MODEL_ALLOW_UNSIGNED=1", path)
        return True
    log.error("model %s has no valid integrity tag (missing, wrong, or no key): NOT loading it. A new model will be trained. "
              "To adopt this file once: python -m detection.behavioral.model_integrity sign %s", path, path)
    return False


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "sign":
        sign(sys.argv[2])
        print("tag written:", sys.argv[2] + ".hmac")
    else:
        print(__doc__)
        sys.exit(2)
