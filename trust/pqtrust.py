"""Crypto-agile hybrid signature trust (Blueprint pillar 5 / section 15 "quantum-ready trust").

Signatures are Ed25519 + ML-DSA-65 (FIPS 204) over the SHA-256 digest of the data (the format inference/hybrid_signing.py uses),
wrapped in a v2 bundle that names the algorithm and the key. A verifier accepts a signature only if
  - the algorithm is known AND allowed by the policy (no silent downgrade to a single algorithm),
  - the key id is in the policy and is active, or retired inside its grace period (never revoked or unknown),
  - the digest matches the data and BOTH signatures verify.
The policy is itself signed by a pinned root key, so editing it (e.g. to allow Ed25519 alone) is detected.
This module has no I/O besides what the callers give it; sealed storage of private keys is in keystore.py."""
import hashlib
import json
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from dilithium_py.ml_dsa import ML_DSA_65 as Dilithium3   # FIPS 204 ML-DSA-65 (the older pre-standard Dilithium3 is NOT interoperable with the Rust agent)

HYBRID = "Ed25519+ML-DSA-65"
ED_ONLY = "Ed25519"
KNOWN_ALGS = (HYBRID, ED_ONLY)          # algorithms this code understands; the policy decides which are allowed
STATUS_OK = ("active", "retired")


class TrustError(Exception):
    def __init__(self, code, detail=""):
        super().__init__("%s%s" % (code, ": " + detail if detail else ""))
        self.code = code


def _raw(pub):
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def key_id(ed_pub_raw, mldsa_pk):
    return hashlib.sha256(ed_pub_raw + mldsa_pk).hexdigest()[:16]


class KeyPair:
    def __init__(self, ed_seed, mldsa_pk, mldsa_sk):
        self.ed_seed, self.mldsa_pk, self.mldsa_sk = ed_seed, mldsa_pk, mldsa_sk
        self._ed = Ed25519PrivateKey.from_private_bytes(ed_seed)
        self.ed_pub_raw = _raw(self._ed.public_key())
        self.key_id = key_id(self.ed_pub_raw, mldsa_pk)

    @classmethod
    def generate(cls):
        ed = Ed25519PrivateKey.generate()
        seed = ed.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        pk, sk = Dilithium3.keygen()
        return cls(seed, pk, sk)

    def public_entry(self, status="active", not_after=None):
        e = {"status": status, "ed25519": self.ed_pub_raw.hex(), "mldsa65": self.mldsa_pk.hex()}
        if not_after is not None:
            e["not_after"] = not_after
        return e

    def secret_blob(self):
        return json.dumps({"ed": self.ed_seed.hex(), "pk": self.mldsa_pk.hex(), "sk": self.mldsa_sk.hex()}).encode()

    @classmethod
    def from_secret_blob(cls, b):
        d = json.loads(b)
        return cls(bytes.fromhex(d["ed"]), bytes.fromhex(d["pk"]), bytes.fromhex(d["sk"]))


def sign(data, kp, alg=HYBRID):
    digest = hashlib.sha256(data).digest()
    b = {"v": 2, "alg": alg, "key_id": kp.key_id, "sha256": digest.hex(), "ed25519": kp._ed.sign(digest).hex()}
    if alg == HYBRID:
        b["mldsa65"] = Dilithium3.sign(kp.mldsa_sk, digest).hex()
    elif alg != ED_ONLY:
        raise TrustError("unknown_algorithm", alg)
    return b


def verify(data, bundle, policy, now=None):
    """Return {"key_id", "alg", "status"} or raise TrustError(code). Codes: malformed, unknown_algorithm, algorithm_not_allowed,
    unknown_key, revoked_key, expired_key, digest_mismatch, bad_signature."""
    now = time.time() if now is None else now
    if not isinstance(bundle, dict) or bundle.get("v") != 2:
        raise TrustError("malformed", "not a v2 signature bundle")
    alg = bundle.get("alg")
    if alg not in KNOWN_ALGS:
        raise TrustError("unknown_algorithm", str(alg))
    if alg not in policy.get("allowed_algs", []):
        raise TrustError("algorithm_not_allowed", "policy does not allow %s" % alg)
    entry = (policy.get("keys") or {}).get(bundle.get("key_id"))
    if entry is None:
        raise TrustError("unknown_key", str(bundle.get("key_id")))
    if entry.get("status") == "revoked":
        raise TrustError("revoked_key", bundle["key_id"])
    if entry.get("status") not in STATUS_OK:
        raise TrustError("unknown_key", "status %s" % entry.get("status"))
    if entry.get("not_after") is not None and now > entry["not_after"]:
        raise TrustError("expired_key", bundle["key_id"])
    digest = hashlib.sha256(data).digest()
    if bundle.get("sha256") != digest.hex():
        raise TrustError("digest_mismatch", "data does not match the signed digest")
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(entry["ed25519"])).verify(bytes.fromhex(bundle["ed25519"]), digest)
    except (InvalidSignature, ValueError, KeyError, TypeError):
        raise TrustError("bad_signature", "Ed25519")
    if alg == HYBRID:
        try:
            ok = Dilithium3.verify(bytes.fromhex(entry["mldsa65"]), digest, bytes.fromhex(bundle["mldsa65"]))
        except Exception:
            ok = False
        if not ok:
            raise TrustError("bad_signature", "ML-DSA-65")
    return {"key_id": bundle["key_id"], "alg": alg, "status": entry["status"]}


def negotiate(offered, policy):
    """Pick the strongest algorithm both sides allow; refuse to fall back below what the policy requires."""
    allowed = [a for a in KNOWN_ALGS if a in policy.get("allowed_algs", [])]       # KNOWN_ALGS is ordered strongest first
    common = [a for a in allowed if a in offered]
    if not common:
        raise TrustError("no_common_algorithm", "offered %s, allowed %s" % (list(offered), allowed))
    if policy.get("require_hybrid") and common[0] != HYBRID:
        raise TrustError("downgrade_refused", "policy requires %s" % HYBRID)
    return common[0]


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def make_policy(root, keys, allowed_algs=(HYBRID,), require_hybrid=True, version=1):
    p = {"version": version, "allowed_algs": list(allowed_algs), "require_hybrid": require_hybrid, "keys": keys}
    return {"policy": p, "signature": sign(canonical(p), root)}


def load_policy(signed, pinned_root_entry, now=None):
    """The policy file is trusted only if the pinned offline root key signed it (hybrid, always)."""
    pinned_id = key_id(bytes.fromhex(pinned_root_entry["ed25519"]), bytes.fromhex(pinned_root_entry["mldsa65"]))
    root_policy = {"allowed_algs": [HYBRID], "keys": {pinned_id: pinned_root_entry}}
    verify(canonical(signed["policy"]), signed["signature"], root_policy, now)
    return signed["policy"]


def rotate(policy, old_id, new_kp, now, grace_s):
    """New policy: the old key stays valid for verification until now+grace_s, the new key is active."""
    keys = json.loads(json.dumps(policy["keys"]))
    if old_id in keys and keys[old_id]["status"] != "revoked":
        keys[old_id].update(status="retired", not_after=now + grace_s)
    keys[new_kp.key_id] = new_kp.public_entry("active")
    return dict(policy, keys=keys, version=policy["version"] + 1)


def revoke(policy, kid):
    keys = json.loads(json.dumps(policy["keys"]))
    keys[kid]["status"] = "revoked"
    keys[kid].pop("not_after", None)
    return dict(policy, keys=keys, version=policy["version"] + 1)
