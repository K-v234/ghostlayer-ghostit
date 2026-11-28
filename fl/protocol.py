"""Signed model packages and signed client updates. Envelopes are canonical JSON text signed as exact bytes (the same
rule as the command channel): verification never depends on re-serialisation. Values are strings, integers and lists;
epsilon and delta travel as strings so infinity and tiny floats are never ambiguous."""
import base64
import hashlib
import json
import time

import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

VERSION = 1
UPDATE_FIELDS = ("v", "round_id", "client_id", "base_sha256", "n_samples", "update", "clip_norm", "epsilon", "delta", "nonce", "created_at")


class ProtocolError(ValueError):
    pass


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def generate_hybrid_keypair():
    """Returns (private, public) in the '<ed25519 hex>.<ML-DSA-65 hex>' form accepted by sign() and verify_sig()."""
    from cryptography.hazmat.primitives import serialization as ser
    from dilithium_py.ml_dsa import ML_DSA_65
    k = Ed25519PrivateKey.generate()
    ed_priv = k.private_bytes(ser.Encoding.Raw, ser.PrivateFormat.Raw, ser.NoEncryption()).hex()
    ed_pub = k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()
    pk, sk = ML_DSA_65.keygen()
    return ed_priv + "." + sk.hex(), ed_pub + "." + pk.hex()


def sign(text, private_hex):
    """Ed25519 signature; if the private key is '<ed>.<ml-dsa>' the signature is Ed25519 (64 B) || ML-DSA-65 (3,309 B)."""
    ed_hex, _, pq_hex = private_hex.partition(".")
    data = text.encode("utf-8")
    sig = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(ed_hex)).sign(data)
    if pq_hex:
        from dilithium_py.ml_dsa import ML_DSA_65
        sig += ML_DSA_65.sign(bytes.fromhex(pq_hex), data)
    return sig.hex()


def verify_sig(text, sig_hex, public_hex):
    """A trusted key with an ML-DSA part requires BOTH signatures (Ed25519-only is a downgrade and is refused);
    a plain Ed25519 key accepts exactly a 64-byte signature."""
    try:
        ed_hex, _, pq_hex = public_hex.partition(".")
        sig, data = bytes.fromhex(sig_hex), text.encode("utf-8")
        if pq_hex:
            if len(sig) <= 64:
                return False
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(ed_hex)).verify(sig[:64], data)
            from dilithium_py.ml_dsa import ML_DSA_65
            return bool(ML_DSA_65.verify(bytes.fromhex(pq_hex), data, sig[64:]))
        if len(sig) != 64:
            return False
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(ed_hex)).verify(sig, data)
        return True
    except (InvalidSignature, ValueError, TypeError, ImportError):
        return False


# ---- models ---------------------------------------------------------------------------------------
def model_statement(version, params, norm_mean, norm_std, parent_sha, reference_version, reference_root):
    return canonical({"version": version, "params_sha256": sha(np.asarray(params, "<f8").tobytes()), "parent_sha256": parent_sha or "",
                      "norm_sha256": sha(np.asarray(norm_mean, "<f8").tobytes() + np.asarray(norm_std, "<f8").tobytes()),
                      "reference_version": reference_version, "reference_root": reference_root})


def verify_model(package, trusted_public_hex):
    """package = {statement, signature, params, norm_mean, norm_std}. True only if the signed statement covers exactly
    these parameters and this normalisation. A client never trains from an unsigned or altered model."""
    try:
        if not verify_sig(package["statement"], package["signature"], trusted_public_hex):
            return False
        st = json.loads(package["statement"])
        return (st["params_sha256"] == sha(np.asarray(package["params"], "<f8").tobytes()) and
                st["norm_sha256"] == sha(np.asarray(package["norm_mean"], "<f8").tobytes() + np.asarray(package["norm_std"], "<f8").tobytes()))
    except (KeyError, ValueError, TypeError):
        return False


# ---- updates --------------------------------------------------------------------------------------
def encode_update(vec):
    return base64.b64encode(np.asarray(vec, dtype="<f4").tobytes()).decode()


def decode_update(s, size):
    raw = base64.b64decode(s.encode(), validate=True)
    if len(raw) != size * 4:
        raise ProtocolError("update has %d values, expected %d" % (len(raw) // 4, size))
    return np.frombuffer(raw, dtype="<f4").astype(np.float64)


def build_update(round_id, client_id, base_sha256, n_samples, vec, clip_norm, epsilon, delta, nonce, private_hex):
    env = {"v": VERSION, "round_id": int(round_id), "client_id": client_id, "base_sha256": base_sha256, "n_samples": int(n_samples),
           "update": encode_update(vec), "clip_norm": repr(float(clip_norm)), "epsilon": repr(float(epsilon)), "delta": repr(float(delta)),
           "nonce": nonce, "created_at": int(time.time())}
    text = canonical(env)
    return text, sign(text, private_hex)


def parse_update(text):
    try:
        env = json.loads(text)
    except ValueError:
        raise ProtocolError("not JSON")
    if not isinstance(env, dict) or set(env) != set(UPDATE_FIELDS) or env["v"] != VERSION:
        raise ProtocolError("unexpected envelope fields")
    for k in ("client_id", "base_sha256", "update", "clip_norm", "epsilon", "delta", "nonce"):
        if not isinstance(env[k], str):
            raise ProtocolError("%s must be a string" % k)
    for k in ("round_id", "n_samples", "created_at"):
        if not isinstance(env[k], int) or isinstance(env[k], bool):
            raise ProtocolError("%s must be an integer" % k)
    return env
