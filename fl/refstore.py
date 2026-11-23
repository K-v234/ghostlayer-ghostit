"""Reference dataset on disk: a numpy archive (no pickle) plus a small JSON file with its signature.
The aggregator refuses a reference whose Merkle root does not match the signature under the trusted public key."""
import json
import os

import numpy as np

from . import merkle


def save(ds, path, signature_hex):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        np.savez(f, X=ds.X, labels=np.asarray(ds.labels, dtype=np.int8), sources=np.asarray(ds.sources, dtype="U16"), version=np.asarray(ds.version))
    os.replace(tmp, path)
    with open(path + ".sig.json", "w") as f:
        json.dump({"signature": signature_hex, "version": ds.version, "root": ds.merkle_root(), "n": len(ds.X)}, f)


def load(path):
    z = np.load(path, allow_pickle=False)
    ds = merkle.ReferenceDataset(z["X"], z["labels"].tolist(), z["sources"].tolist(), str(z["version"]))
    with open(path + ".sig.json") as f:
        return ds, json.load(f)["signature"]
