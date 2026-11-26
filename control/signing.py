"""Signed command envelopes (blueprint section 05 C).

The envelope is canonical JSON text; the signature is Ed25519 over its UTF-8 bytes. Agents verify the bytes
they receive and only then parse them, so no re-serialisation can differ between Python and Rust.
Envelope values are strings, integers, booleans, lists and objects only (no floats).

The command key is separate from the capsule release key: a leak of one does not compromise the other.
The internet-facing control service never holds it: commands are signed when they are enqueued.
`check` is the reference for what an agent must enforce before executing anything.
"""
import json
import re
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

ENVELOPE_VERSION = 1
MLDSA = "ml-dsa-65"          # optional second algorithm of a signer entry; when present BOTH signatures are required
ED_SIG_LEN, MLDSA_SIG_LEN = 64, 3309
NAME = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
FIELDS = ("v", "command_id", "tenant_id", "endpoint_id", "action_class", "parameters", "created_at", "not_before",
          "expires_at", "policy_version", "actor", "idempotency_key", "verification", "signer")


class EnvelopeError(ValueError):
    pass


def iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def check_parameters(p):
    if not isinstance(p, dict) or len(p) > 16:
        raise EnvelopeError("parameters must be an object with at most 16 entries")
    for k, v in p.items():
        if not isinstance(k, str) or not NAME.match(k[:128]) or len(k) > 64:
            raise EnvelopeError("bad parameter name %r" % (k,))
        if isinstance(v, bool) or isinstance(v, int):
            continue
        if not isinstance(v, str) or len(v) > 512:
            raise EnvelopeError("parameter %s must be a string up to 512 chars, an integer or a boolean" % k)
    return p


def build(**f):
    """Canonical envelope text. All FIELDS except 'v' are required."""
    env = {"v": ENVELOPE_VERSION}
    for k in FIELDS[1:]:
        if k not in f:
            raise EnvelopeError("missing field " + k)
        env[k] = f[k]
    for k in ("command_id", "tenant_id", "endpoint_id", "action_class", "signer"):
        if not isinstance(env[k], str) or not env[k]:
            raise EnvelopeError(k + " must be a non-empty string")
    for k in ("tenant_id", "endpoint_id"):
        if not NAME.match(env[k]):
            raise EnvelopeError("invalid " + k)
    check_parameters(env["parameters"])
    if not isinstance(env["policy_version"], int) or isinstance(env["policy_version"], bool) or env["policy_version"] < 0:
        raise EnvelopeError("policy_version must be an integer >= 0")
    if not isinstance(env["verification"], list) or not all(isinstance(x, str) for x in env["verification"]):
        raise EnvelopeError("verification must be a list of names")
    for k in ("created_at", "not_before", "expires_at"):
        try:
            parse_time(env[k])
        except (ValueError, TypeError):
            raise EnvelopeError("%s must be a UTC timestamp like 2026-01-01T00:00:00Z" % k)
    return canonical(env)


# ---- keys ----------------------------------------------------------------------------------------
def generate_keypair():
    k = Ed25519PrivateKey.generate()
    priv = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return priv.hex(), pub.hex()


def _mldsa():
    from dilithium_py.ml_dsa import ML_DSA_65          # FIPS 204; imported only when a hybrid key is used
    return ML_DSA_65


def generate_mldsa_keypair():
    pk, sk = _mldsa().keygen()
    return sk.hex(), pk.hex()


def sign(envelope_text, private_hex, mldsa_sk_hex=None):
    """Hex signature. Ed25519 alone, or Ed25519 (64 bytes) followed by ML-DSA-65 (3,309 bytes) over the same bytes."""
    data = envelope_text.encode("utf-8")
    sig = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(private_hex)).sign(data)
    if mldsa_sk_hex:
        sig += _mldsa().sign(bytes.fromhex(mldsa_sk_hex), data)
    return sig.hex()


def verify(envelope_bytes, signature_hex, trusted):
    """Parsed envelope if the signature is valid for a trusted signer named inside it; otherwise None. Never raises.
    trusted = {signer_id: {"ed25519": public_key_hex}}"""
    try:
        env = json.loads(bytes(envelope_bytes).decode("utf-8"))
        keys = trusted.get(env.get("signer"))
        if not isinstance(keys, dict) or set(keys) - {"not_after", "not_before", "revoked", "ml-dsa-65"} != {"ed25519"} \
                or str(keys.get("revoked", "")).lower() == "true":
            return None
        sig = bytes.fromhex(signature_hex)
        pq_pub = keys.get(MLDSA)
        if pq_pub is None:
            ed_sig, pq_sig = sig, None
        else:                                  # hybrid signer: both halves are required (no downgrade)
            if len(sig) != ED_SIG_LEN + MLDSA_SIG_LEN:
                return None
            ed_sig, pq_sig = sig[:ED_SIG_LEN], sig[ED_SIG_LEN:]
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(keys["ed25519"])).verify(ed_sig, bytes(envelope_bytes))
        if pq_sig is not None:
            try:
                ok = _mldsa().verify(bytes.fromhex(pq_pub), bytes(envelope_bytes), pq_sig)
            except Exception:
                ok = False
            if not ok:
                return None
        return env if env.get("v") == ENVELOPE_VERSION else None
    except (InvalidSignature, ValueError, TypeError, AttributeError, UnicodeDecodeError):
        return None


def check(env, tenant, endpoint, now, seen, supported, skew_s=60):
    """What an agent must verify after the signature: None if it may run, else a reason string.
    seen = command ids already executed (replay), supported = action classes this agent implements."""
    if env.get("tenant_id") != tenant or env.get("endpoint_id") != endpoint:
        return "wrong_target"
    if env.get("command_id") in seen:
        return "replayed"
    try:
        nb, exp = parse_time(env["not_before"]), parse_time(env["expires_at"])
    except (KeyError, ValueError):
        return "bad_time"
    ts = now.timestamp()
    if ts + skew_s < nb.timestamp():
        return "not_yet_valid"
    if ts - skew_s >= exp.timestamp():
        return "expired"
    if env.get("action_class") not in supported:
        return "unsupported_action"
    return None
