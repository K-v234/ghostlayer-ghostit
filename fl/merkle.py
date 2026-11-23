"""Merkle-signed reference dataset (Tech Spec 10.2). Leaves and inner nodes are domain separated, so a leaf can
never be passed off as an inner node. The root and the model-normalisation statistics are what the Ghost Layer
FL key signs; clients and the server both verify before using the data."""
import hashlib
import json
import struct

import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

SOURCES = ("redteam", "synthetic", "darpa_tc")


class DatasetError(ValueError):
    pass


def generate_keypair():
    k = Ed25519PrivateKey.generate()
    return (k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()).hex(),
            k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex())


def leaf_bytes(x, label, source):
    """Canonical sample bytes: source id, label, dimension, float32 little endian."""
    x = np.asarray(x, dtype="<f4")
    return struct.pack("<BBH", SOURCES.index(source), int(label), len(x)) + x.tobytes()


def root(leaves):
    if not leaves:
        raise DatasetError("empty dataset")
    level = [hashlib.sha256(b"\x00" + l).digest() for l in leaves]
    while len(level) > 1:
        nxt = [hashlib.sha256(b"\x01" + level[i] + level[i + 1]).digest() for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0].hex()


class ReferenceDataset:
    """X (n, d), labels (0 benign, 1 malicious), sources (one of SOURCES per row), version string."""

    def __init__(self, X, labels, sources, version):
        self.X = np.asarray(X, dtype=np.float32)
        self.labels = [int(l) for l in labels]
        self.sources = list(sources)
        self.version = version
        if not (len(self.X) == len(self.labels) == len(self.sources)):
            raise DatasetError("X, labels and sources must have the same length")
        if any(s not in SOURCES for s in self.sources) or any(l not in (0, 1) for l in self.labels):
            raise DatasetError("bad label or source")

    def merkle_root(self):
        return root([leaf_bytes(x, l, s) for x, l, s in zip(self.X, self.labels, self.sources)])

    def benign(self):
        return self.X[[i for i, l in enumerate(self.labels) if l == 0]]

    def malicious(self):
        return self.X[[i for i, l in enumerate(self.labels) if l == 1]]

    def stats(self):
        """Normalisation of the benign reference, shared by every participant so vectors are comparable."""
        b = self.benign().astype(np.float64)
        return b.mean(0), np.maximum(b.std(0), 1e-6)

    def statement(self):
        return json.dumps({"version": self.version, "root": self.merkle_root(), "n": len(self.X), "d": int(self.X.shape[1])},
                          sort_keys=True, separators=(",", ":"))

    def sign(self, private_hex):
        return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_hex)).sign(self.statement().encode()).hex()


def verify(ds, signature_hex, trusted_public_hex):
    """True only if the dataset hashes to the signed root under the trusted key. Raises DatasetError otherwise."""
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(trusted_public_hex)).verify(bytes.fromhex(signature_hex), ds.statement().encode())
    except (InvalidSignature, ValueError):
        raise DatasetError("reference dataset does not match its signature (tampered, reordered or signed by another key)")
    return True
