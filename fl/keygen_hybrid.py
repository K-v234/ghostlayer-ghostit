"""Writes a hybrid (Ed25519 + ML-DSA-65) FL model signing key pair:  python -m fl.keygen_hybrid OUT_DIR
OUT_DIR/model.key (private, mode 600) and OUT_DIR/model.pub (public). Nothing secret is printed."""
import os
import sys

from . import protocol


def main(out):
    os.makedirs(out, mode=0o700, exist_ok=True)
    priv, pub = protocol.generate_hybrid_keypair()
    for name, val, mode in (("model.key", priv, 0o600), ("model.pub", pub, 0o644)):
        fd = os.open(os.path.join(out, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        with os.fdopen(fd, "w") as f:
            f.write(val)
    print("wrote %s/model.key and model.pub (ed25519 + ml-dsa-65)" % out)


if __name__ == "__main__":
    main(sys.argv[1])
