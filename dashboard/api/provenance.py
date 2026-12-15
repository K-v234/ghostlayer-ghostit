"""Certificates, keys and provenance read API (Trust screen). It reads PUBLIC records only: the root public key and signing
policy, the model files and which signature files sit next to them, and the command-trust file with its signers and
validity windows. It never reads a private key and it does NOT re-verify signatures: it reports that a signature file is
present. Verification happens when a model is loaded and at deployment (python3 -m trust.cli verify). Nothing here writes."""
import datetime
import hashlib
import json
import logging
import os

TRUST_PUB = os.environ.get("GHOST_TRUST_PUB_DIR", "/etc/ghostit/trust-pub")
COMMAND_DIR = os.environ.get("GHOST_COMMAND_TRUST_DIR", "/app/control/trust")
MODELS_DIR = os.environ.get("GHOST_MODELS_DIR", "/app/models")

TRANSPORT = {
    "source": "tests of 4 Dec 2026 (not a live measurement)",
    "items": [
        "The agent's gRPC clients offer the hybrid post-quantum key exchange X25519MLKEM768 (seen in a captured ClientHello).",
        "The gateway and the command service accept it when it is the only group offered.",
        "That it is actually negotiated on live agent connections has not been proven.",
    ],
}
NOTES = [
    "Signatures are shown as present, not re-verified here: verification runs when a model is loaded and at deployment.",
    "Only public keys and file names are read. No private key is ever read by this screen.",
]
_ALG = {"ed25519": "Ed25519", "mldsa65": "ML-DSA-65", "ml-dsa-65": "ML-DSA-65"}
_sha_cache = {}
log = logging.getLogger("provenance")
FL_SQL = ("SELECT model_version, signer, length(signature) AS sig_chars, left(params_sha256, 16) AS params, round_id, created_at "
          "FROM fl_models ORDER BY model_version DESC LIMIT 10")
HYBRID_MIN_CHARS = 6000   # Ed25519 (64 B) + ML-DSA-65 (3,309 B) = 6,746 hex characters; Ed25519 alone = 128


def read_fl_models(pg):
    """Federated model releases: version, signer label, signature LENGTH, parameter hash prefix. Never the signature itself."""
    if pg is None:
        return None
    try:
        with pg() as c:
            rows = c.execute(FL_SQL).fetchall()
        out = []
        for r in rows:
            n = int(r["sig_chars"])
            ca = r["created_at"]
            out.append({"version": int(r["model_version"]), "signer": r["signer"], "signature_chars": n,
                        "hybrid_by_length": n >= HYBRID_MIN_CHARS, "params": r["params"], "round_id": r["round_id"],
                        "created_at": ca.isoformat() if hasattr(ca, "isoformat") else str(ca)})
        return out
    except Exception as ex:
        log.warning("federated model records unreadable: %s", ex)
        return None


def _read_json(path):
    try:
        with open(path) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else None
    except (OSError, ValueError):
        return None


def _algs(entry):
    out = []
    for k in ("ed25519", "mldsa65", "ml-dsa-65"):
        if entry.get(k) and _ALG[k] not in out:
            out.append(_ALG[k])
    return out


def _ts(v):
    if not isinstance(v, str):
        return None
    try:
        return datetime.datetime.strptime(v, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        return None


def signer_state(entry, now):
    """valid / revoked / expired / not_yet_valid / bad_window, by the same rules the agent applies."""
    if entry.get("revoked"):
        return "revoked"
    nb, na = _ts(entry.get("not_before")), _ts(entry.get("not_after"))
    if (entry.get("not_before") and nb is None) or (entry.get("not_after") and na is None) or (nb and na and nb > na):
        return "bad_window"
    if nb and now < nb:
        return "not_yet_valid"
    if na and now >= na:
        return "expired"
    return "valid"


def _sha(path):
    try:
        st = os.stat(path)
        key = (path, st.st_mtime_ns, st.st_size)
        if key not in _sha_cache:
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            _sha_cache[key] = h.hexdigest()
        return _sha_cache[key]
    except OSError:
        return None


def _root(doc):
    if not doc:
        return None
    e = doc.get("entry") if isinstance(doc.get("entry"), dict) else {}
    return {"key_id": doc.get("key_id"), "status": e.get("status"), "algorithms": _algs(e)}


def _policy(doc):
    if not doc or not isinstance(doc.get("policy"), dict):
        return None
    p, sig = doc["policy"], (doc.get("signature") if isinstance(doc.get("signature"), dict) else {})
    keys = p.get("keys") if isinstance(p.get("keys"), dict) else {}
    return {"version": p.get("version"), "allowed_algs": list(p.get("allowed_algs") or []), "require_hybrid": bool(p.get("require_hybrid")),
            "signed_by": sig.get("key_id"), "signature_alg": sig.get("alg"),
            "signature_parts": {"ed25519": bool(sig.get("ed25519")), "ml_dsa_65": bool(sig.get("mldsa65"))},
            "digest": str(sig.get("sha256") or "")[:16],
            "signers": [{"key_id": k, "status": v.get("status"), "algorithms": _algs(v)} for k, v in sorted(keys.items()) if isinstance(v, dict)]}


def _models(models_dir):
    try:
        names = sorted(n for n in os.listdir(models_dir) if n.endswith(".onnx"))
    except OSError:
        return None
    rows = []
    for n in names:
        p = os.path.join(models_dir, n)
        try:
            st = os.stat(p)
        except OSError:
            continue
        rows.append({"name": n, "size": st.st_size, "sha256": (_sha(p) or "")[:16],
                     "modified": datetime.datetime.fromtimestamp(st.st_mtime, datetime.timezone.utc).isoformat(),
                     "signatures": {"ed25519": os.path.exists(p + ".sig"), "hybrid": os.path.exists(p + ".hybrid.sig"),
                                    "trust": os.path.exists(p + ".trust.sig")}})
    return rows


def _command(command_dir, now):
    ct = _read_json(os.path.join(command_dir, "command_trust.json"))
    if ct is None:
        return None
    anchor = _read_json(os.path.join(command_dir, "command_trust.anchor.json"))
    return {"signers": [{"signer": n, "algorithms": _algs(e), "not_before": e.get("not_before"), "not_after": e.get("not_after"),
                         "revoked": bool(e.get("revoked")), "state": signer_state(e, now)} for n, e in sorted(ct.items()) if isinstance(e, dict)],
            "trust_file_signed": os.path.exists(os.path.join(command_dir, "command_trust.json.trust.sig")),
            "anchor": {"present": anchor is not None, "algorithms": _algs(anchor or {})}}


def overview(trust_pub=None, command_dir=None, models_dir=None, now=None, fl_models=None):
    """Pure function over the files: what the screen shows."""
    now = now or datetime.datetime.now(datetime.timezone.utc)
    tp = trust_pub or TRUST_PUB
    root = _root(_read_json(os.path.join(tp, "root.pub.json")))
    policy = _policy(_read_json(os.path.join(tp, "policy.json")))
    models = _models(models_dir or MODELS_DIR)
    command = _command(command_dir or COMMAND_DIR, now)
    d = {"available": any(x is not None for x in (root, policy, models, command)), "root": root, "policy": policy, "models": models,
         "command": command, "fl_models": fl_models, "transport": dict(TRANSPORT), "notes": list(NOTES)}
    if not d["available"]:
        d["note"] = "The public trust files cannot be read right now."
    return d


def register(r, verify_session, pg=None):
    from fastapi import Depends

    @r.get("/provenance/overview")
    def provenance_overview(s=Depends(verify_session)):
        import authz
        authz.require_identity(s)
        return overview(fl_models=read_fl_models(pg))
