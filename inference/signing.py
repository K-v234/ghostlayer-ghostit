"""
Ghost IT — C8: Model Signing + Verification

All ONNX models signed with Ed25519 before deployment.
Verification happens at load time — tampered model = refused.

Copyright (c) 2026 Ghost Layer Technologies. All rights reserved.
"""
from __future__ import annotations
import os
import json
import logging
import hashlib
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey
)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature

log = logging.getLogger(__name__)

# Hybrid signing (Ed25519 + ML-DSA-65)
try:
    from inference.hybrid_signing import sign_file as hybrid_sign_file, verify_file as hybrid_verify_file
    HYBRID_AVAILABLE = True
except ImportError:
    HYBRID_AVAILABLE = False
    log.warning("Hybrid signing not available — Ed25519 only")

KEYS_DIR    = os.environ.get("GHOST_MODEL_KEYS_DIR") or os.path.expanduser("~/ghostlayer/data/model_keys")
SIGNING_KEY = os.path.join(KEYS_DIR, "model_signing.key")
VERIFY_KEY  = os.path.join(KEYS_DIR, "model_signing.pub")


def generate_signing_keypair():
    """Generate Ed25519 keypair for model signing. Run once."""
    os.makedirs(KEYS_DIR, exist_ok=True)

    private_key = Ed25519PrivateKey.generate()
    public_key  = private_key.public_key()

    # Save private key
    with open(SIGNING_KEY, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        ))
    os.chmod(SIGNING_KEY, 0o600)

    # Save public key
    with open(VERIFY_KEY, "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))

    log.info(f"Ed25519 keypair generated: {KEYS_DIR}")
    return private_key, public_key


def load_private_key() -> Ed25519PrivateKey:
    with open(SIGNING_KEY, "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


def load_public_key() -> Ed25519PublicKey:
    with open(VERIFY_KEY, "rb") as f:
        return serialization.load_pem_public_key(f.read())


def sign_model(model_path: str, model_version: int | None = None) -> str:
    """
    Sign an ONNX model file with Ed25519.
    Returns path to signature file (.sig).
    Creates a manifest with model hash + metadata.
    """
    private_key = load_private_key()

    # Hash the model file
    with open(model_path, "rb") as f:
        model_bytes = f.read()
    model_hash = hashlib.sha256(model_bytes).hexdigest()

    # Create manifest
    manifest = {
        "model_path": os.path.basename(model_path),
        "sha256":     model_hash,
        "size_bytes": len(model_bytes),
        "version":    "0.1.0",
    }
    if model_version is not None:
        manifest["model_version"] = int(model_version)
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode()

    # Sign manifest
    signature = private_key.sign(manifest_bytes)

    # Write signature bundle
    sig_path = model_path + ".sig"
    bundle = {
        "manifest":  manifest,
        "signature": signature.hex(),
    }
    with open(sig_path, "w") as f:
        json.dump(bundle, f, indent=2)

    log.info(f"Model signed: {model_path} → {sig_path}")
    # Hybrid: also sign with ML-DSA-65
    if HYBRID_AVAILABLE:
        try:
            hybrid_sign_file(model_path)
            log.info(f"Hybrid signed (Ed25519+ML-DSA-65): {model_path}")
        except Exception as e:
            log.warning(f"Hybrid signing failed: {e}")
    return sig_path


def _trust_check(model_path: str) -> None:
    """Hybrid signature policy (trust/ layer): enforced when GHOST_TRUST_DIR is set, unchanged behaviour otherwise (not yet rolled out)."""
    tdir = os.environ.get("GHOST_TRUST_DIR")
    if not tdir:
        return
    from trust import pqtrust
    try:
        with open(os.path.join(tdir, "root.pub.json")) as f:
            root = json.load(f)["entry"]
        with open(os.path.join(tdir, "policy.json")) as f:
            policy = pqtrust.load_policy(json.load(f), root)
        with open(model_path + ".trust.sig") as f:
            bundle = json.load(f)
        with open(model_path, "rb") as f:
            pqtrust.verify(f.read(), bundle, policy)
    except (OSError, ValueError, KeyError, pqtrust.TrustError) as e:
        raise SecurityError(f"trust policy refused {model_path}: {e}")


def _anti_rollback(model_path: str, manifest: dict) -> None:
    """Models promoted by the learning loop carry a signed, monotonic model_version. Once a version has been accepted for a model name,
    a lower one, or an unversioned file, is refused. The highest accepted version is kept in GHOST_MODEL_STATE (default: next to the
    model). Models that never had a version are unaffected."""
    name = os.path.basename(model_path)
    name = name[:-5] if name.endswith(".onnx") else name
    state_path = os.environ.get("GHOST_MODEL_STATE") or os.path.join(os.path.dirname(os.path.abspath(model_path)), ".model_versions.json")
    try:
        with open(state_path) as f:
            state = json.load(f)
        if not isinstance(state, dict):
            raise ValueError("not a mapping")
    except FileNotFoundError:
        state = {}                       # first run: nothing accepted yet
    except (OSError, ValueError) as e:
        # WI-ML-02: an unreadable or corrupt state file must not silently reset the protection to "nothing accepted"
        raise SecurityError(f"model version state {state_path} is unreadable or corrupt ({type(e).__name__}): refusing to load {model_path}. "
                            "Restore it from backup; do not delete it to get past this")
    highest = state.get(name)
    v = manifest.get("model_version")
    if highest is not None:
        if v is None:
            raise SecurityError(f"ROLLBACK refused for {model_path}: unversioned model, version {highest} was already accepted")
        if int(v) < int(highest):
            raise SecurityError(f"ROLLBACK refused for {model_path}: version {v} is lower than the accepted {highest}")
    if v is not None and (highest is None or int(v) > int(highest)):
        state[name] = int(v)
        try:
            tmp = state_path + ".tmp"
            with open(tmp, "w") as f:
                json.dump(state, f)
            os.replace(tmp, state_path)
        except OSError as e:
            if os.environ.get("GHOST_PROFILE", "dev").strip().lower().startswith(("production", "prod", "pilot")):
                # WI-ML-02: in production an unrecorded version means a later downgrade could not be detected
                raise SecurityError(f"could not record accepted model version ({e}): refusing to load {model_path}; set GHOST_MODEL_STATE to a writable persistent path")
            log.warning(f"could not record accepted model version ({e}): set GHOST_MODEL_STATE to a writable path")


def verify_model(model_path: str) -> bool:
    """
    Verify ONNX model signature before loading.
    Returns True if valid, raises SecurityError if tampered.
    """
    sig_path = model_path + ".sig"

    if not os.path.exists(sig_path):
        raise SecurityError(f"No signature file for {model_path}")

    public_key = load_public_key()

    with open(sig_path) as f:
        bundle = json.load(f)

    manifest   = bundle["manifest"]
    signature  = bytes.fromhex(bundle["signature"])
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode()

    # Verify signature
    try:
        public_key.verify(signature, manifest_bytes)
    except InvalidSignature:
        raise SecurityError(f"INVALID SIGNATURE for {model_path} — possible tampering")

    # Verify file hash
    with open(model_path, "rb") as f:
        actual_hash = hashlib.sha256(f.read()).hexdigest()

    if actual_hash != manifest["sha256"]:
        raise SecurityError(
            f"HASH MISMATCH for {model_path} — "
            f"expected {manifest['sha256']}, got {actual_hash}"
        )

    _trust_check(model_path)
    _anti_rollback(model_path, manifest)
    log.info(f"Model verified OK: {model_path}")
    return True


class SecurityError(Exception):
    pass
