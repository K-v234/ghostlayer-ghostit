"""Causal Recovery Capsules: formal schema, canonical form, Ed25519 signing and verification.

A capsule is declarative. It names permitted action TYPES; what an action type does is decided by the
platform adapter that the capsule's scope selects, never by the capsule. Nothing here executes anything.
The private signing key is never on the server: capsules are signed offline (gcrf.cli sign) and the
server only holds the public keys it trusts (gcrf/trust/trusted_signers.json).
"""
import hashlib
import json
import os
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

TIERS = ("auto", "policy_defined", "human")
CLASSIFICATIONS = ("benign_failure", "misconfiguration", "tampering", "compromise", "unknown")
DEFAULT_TRUST = os.path.join(os.path.dirname(os.path.abspath(__file__)), "trust", "trusted_signers.json")


class CapsuleError(ValueError):
    pass


def _need(cond, msg):
    if not cond:
        raise CapsuleError(msg)


def _pos_int(m, key):
    v = m.get(key)
    _need(isinstance(v, int) and not isinstance(v, bool) and v > 0, "%s must be a positive integer" % key)


def validate(m):
    """Structural validation. Raises CapsuleError naming the first problem; returns the manifest."""
    _need(isinstance(m, dict), "manifest must be an object")
    for k in ("capsule_id", "version", "signer"):
        _need(isinstance(m.get(k), str) and m[k].strip(), "%s must be a non-empty string" % k)
    scope = m.get("scope")
    _need(isinstance(scope, dict) and isinstance(scope.get("component"), str) and scope["component"],
          "scope.component is required")
    cls = scope.get("classifications", ["benign_failure", "misconfiguration"])
    _need(isinstance(cls, list) and cls and all(c in CLASSIFICATIONS for c in cls),
          "scope.classifications must be a non-empty list of %s" % (CLASSIFICATIONS,))
    for k in ("causal_signature", "preconditions", "verification"):
        v = m.get(k)
        _need(isinstance(v, list) and all(isinstance(x, str) and x for x in v), "%s must be a list of names" % k)
    _need(m["causal_signature"], "causal_signature must not be empty: a capsule must match a causal pattern")
    _need(m["verification"], "verification must not be empty: a repair needs proof")
    acts = m.get("actions")
    _need(isinstance(acts, list) and acts, "actions must be a non-empty list")
    for i, a in enumerate(acts):
        _need(isinstance(a, dict) and isinstance(a.get("type"), str) and a["type"], "actions[%d].type is required" % i)
        _need(a.get("idempotent") is True, "actions[%d] must be idempotent" % i)
        t = a.get("timeout_seconds", 30)
        _need(isinstance(t, int) and not isinstance(t, bool) and 0 < t <= 600, "actions[%d].timeout_seconds must be 1..600" % i)
    rb = m.get("rollback")
    _need(isinstance(rb, str) and rb.strip(), "rollback is required: every capsule must be reversible")
    _need(m.get("approval_tier") in TIERS, "approval_tier must be one of %s" % (TIERS,))
    budget = m.get("recovery_budget")
    _need(isinstance(budget, dict), "recovery_budget is required")
    for k in ("max_attempts", "cooldown_seconds", "lease_ttl_seconds"):
        _pos_int(budget, k)
    env = m.get("risk_envelope", {})
    _need(isinstance(env, dict), "risk_envelope must be an object")
    for k in ("max_blast_radius", "autonomy_tier"):
        if k in env:
            _need(isinstance(env[k], int) and not isinstance(env[k], bool) and env[k] >= 0, "risk_envelope.%s must be >= 0" % k)
    mw = m.get("min_independent_witnesses", 2)
    _need(isinstance(mw, int) and not isinstance(mw, bool) and mw >= 1, "min_independent_witnesses must be >= 1")
    if "expires_at" in m:
        expires(m)
    return m


def expires(m):
    try:
        d = datetime.fromisoformat(str(m["expires_at"]).replace("Z", "+00:00"))
    except ValueError:
        raise CapsuleError("expires_at must be an ISO-8601 timestamp")
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def is_expired(m, now=None):
    return "expires_at" in m and (now or datetime.now(timezone.utc)) >= expires(m)


def canonical(m):
    return json.dumps(m, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest(m):
    return hashlib.sha256(canonical(m)).hexdigest()


# ---- keys and signatures ------------------------------------------------------------------------
def generate_keypair():
    k = Ed25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return priv.hex(), pub.hex()


def sign(m, private_hex):
    validate(m)
    return {"ed25519": Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_hex)).sign(canonical(m)).hex()}


def load_trust(path=None):
    p = path or os.environ.get("GCRF_TRUST_FILE", DEFAULT_TRUST)
    try:
        with open(p) as f:
            t = json.load(f)
    except FileNotFoundError:
        return {}
    _need(isinstance(t, dict), "trust file must map signer -> {algorithm: public key}")
    return t


def verify(m, signatures, trusted):
    """True only if the manifest's signer is trusted and every algorithm the trust policy lists for that
    signer has a valid signature over the canonical manifest. Never raises."""
    try:
        keys = trusted.get(m.get("signer"))
        if not isinstance(keys, dict) or not keys or not isinstance(signatures, dict):
            return False
        for algo, pub_hex in keys.items():
            if algo != "ed25519":
                return False                       # a policy asking for an algorithm we cannot check fails closed
            sig = signatures.get(algo)
            if not isinstance(sig, str):
                return False
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(bytes.fromhex(sig), canonical(m))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False
