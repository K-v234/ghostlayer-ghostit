"""TEN-06 / TEN-07 / AI-14: who may speak for a deployment on the Threat Mesh.
One shared internal secret cannot prove WHICH deployment sends a report, so a malicious or confused deployment could confirm its own signal
under many names and make a pattern look independently confirmed. Each deployment now has its own token; the server stores only the
SHA-256 of it.

  GHOST_MESH_KEYS_FILE   JSON file {"deployment-name": "<sha256 hex of that deployment's token>", ...}   (create with: python -m mesh_auth hash TOKEN)
  GHOST_MESH_REQUIRE_KEYS=1   refuse every report while no key file is configured (the safe production setting)
The sender passes its token in the header  X-Mesh-Key. A token only ever speaks for the one deployment it was issued to."""
import hashlib
import hmac
import json
import os
import sys

UNNAMED = {"", "unknown-deployment", "unknown"}


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def load_keys(path):
    """{deployment: sha256hex}. Returns None when no file is configured; raises ValueError when the file is unusable (fail closed)."""
    if not path:
        return None
    try:
        with open(path) as f:
            data = json.load(f)
    except (OSError, ValueError) as e:
        raise ValueError("mesh key file %s unusable: %s" % (path, e))
    if not isinstance(data, dict) or not all(isinstance(k, str) and isinstance(v, str) and len(v) == 64 for k, v in data.items()):
        raise ValueError("mesh key file %s must map deployment names to 64-character sha256 hex strings" % path)
    return {k.strip(): v.lower() for k, v in data.items() if k.strip() and k.strip() not in UNNAMED}


def authorize(deployment, presented_token, keys, require_keys=False):
    """(allowed, reason). `keys` is load_keys() output."""
    dep = (deployment or "").strip()
    if dep in UNNAMED:
        return False, "unnamed_deployment"
    if keys is None:
        return (False, "no_keys_configured") if require_keys else (True, "unauthenticated_mode")
    want = keys.get(dep)
    if want is None:
        return False, "unknown_deployment"
    if not presented_token:
        return False, "missing_key"
    if not hmac.compare_digest(want, token_hash(presented_token)):
        return False, "bad_key"
    return True, "ok"


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "hash":
        print(token_hash(sys.argv[2]))
    else:
        print(__doc__)
        sys.exit(2)
