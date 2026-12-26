"""GIE-05: one governed model lifecycle (file based, no new service).

States: candidate -> shadow -> approved -> active -> retired; any pre-active state -> rejected. Signature-valid is NOT approved: approval is a separate,
signed record by a named approver listed in approvers.json, tied to the artifact hash and the shadow gate result. Nothing here trains a model, calls GCRF
or touches a running scorer: it keeps the files and pointers, and a runtime that wants the model reads active.json (verifying it again).

Layout under <root>/<name>/:   versions/<n>/{model.onnx, model.onnx.sig, manifest.json}   active.json   known_good.json   floor.json   mode.json   events.jsonl
Modes (mode.json): legacy_active (default: the existing scorer is in charge, this registry is ignored), shadow_candidate, approved_active, disabled.

Rules enforced:
  * versions are monotonic integers; a manifest names schema, label schema, dataset hashes, evaluation report hash, metrics, thresholds, use, limits
  * activation verifies hash, signature, schema compatibility with the runtime, version >= floor, approval signature and the approver; every check fails closed
  * the anti-rollback floor is written BEFORE the pointer moves; if it cannot be written, activation is refused (not a warning)
  * pointer and state files are replaced atomically (temp file, fsync, rename, fsync directory); a crash leaves the old pointer or the new one, never half
  * rollback re-verifies the last known-good artifact and installs it again under a NEW higher signed version (the runtime refuses lower signed versions by
    design); without a signer the rollback is refused and nothing changes. It never just selects a registry row."""
from __future__ import annotations

import hashlib
import json
import os
import time

STATES = ("candidate", "shadow", "approved", "active", "retired", "rejected")
MODES = ("legacy_active", "shadow_candidate", "approved_active", "disabled")
EDGES = {"candidate": {"shadow", "rejected"}, "shadow": {"approved", "rejected", "candidate"}, "approved": {"active", "rejected", "shadow"},
         "active": {"retired"}, "retired": set(), "rejected": set()}
REQUIRED = ("model_name", "feature_schema_id", "label_schema", "training_commit", "dependencies", "datasets", "sample_counts", "evaluation_report_sha256",
            "metrics", "thresholds", "intended_use", "limitations")


class LifecycleError(Exception):
    pass


# ------------------------------------------------------------------ files
def _fsync_dir(path):
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def atomic_write(path, data: bytes):
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    tmp = path + ".tmp.%d" % os.getpid()
    with open(tmp, "wb") as fh:
        fh.write(data)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    _fsync_dir(d)


def _jw(path, obj):
    atomic_write(path, json.dumps(obj, indent=2, sort_keys=True).encode())


def _jr(path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        if default is not None:
            return default
        raise
    except ValueError as ex:
        raise LifecycleError("%s is corrupt (%s): refusing to continue; restore it from backup" % (path, ex))


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


class Registry:
    def __init__(self, root, name):
        if not name or "/" in name or name.startswith("."):
            raise LifecycleError("bad model name")
        self.dir = os.path.join(root, name)
        self.name = name
        os.makedirs(os.path.join(self.dir, "versions"), exist_ok=True)

    def p(self, *a):
        return os.path.join(self.dir, *a)

    def vdir(self, n):
        return self.p("versions", str(int(n)))

    def versions(self):
        return sorted(int(x) for x in os.listdir(self.p("versions")) if x.isdigit())

    def manifest(self, n):
        return _jr(os.path.join(self.vdir(n), "manifest.json"))

    def audit(self, event, **kw):
        with open(self.p("events.jsonl"), "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"t": time.time(), "event": event, **kw}, sort_keys=True) + "\n")
            fh.flush()
            os.fsync(fh.fileno())

    # -------------------------------------------------------------- mode
    def mode(self):
        return _jr(self.p("mode.json"), {"mode": "legacy_active"})["mode"]

    def set_mode(self, mode, who):
        if mode not in MODES:
            raise LifecycleError("unknown mode")
        if mode == "approved_active" and not self.active():
            raise LifecycleError("approved_active needs an active model")
        _jw(self.p("mode.json"), {"mode": mode, "by": who, "t": time.time()})
        self.audit("mode", mode=mode, by=who)

    def kill_switch(self, who):
        """One step: the registry stops serving. The legacy scorer and GCRF are untouched; active.json is kept for the audit trail."""
        self.set_mode("disabled", who)

    def active(self):
        return _jr(self.p("active.json"), {}) or None

    def floor(self):
        return int(_jr(self.p("floor.json"), {"highest": 0})["highest"])

    # -------------------------------------------------------------- candidate
    def create_candidate(self, artifact, manifest: dict, sig_path=None):
        missing = [k for k in REQUIRED if k not in manifest or manifest[k] in (None, "", [], {})]
        if missing:
            raise LifecycleError("manifest is missing: %s" % ", ".join(missing))
        if manifest["model_name"] != self.name:
            raise LifecycleError("manifest names another model")
        n = (self.versions() or [0])[-1] + 1
        n = max(n, self.floor() + 1)                                  # never reuse or go below a version the runtime has accepted
        vd = self.vdir(n)
        os.makedirs(vd, exist_ok=False)
        with open(artifact, "rb") as fh:
            atomic_write(os.path.join(vd, "model.onnx"), fh.read())
        if sig_path:
            with open(sig_path, "rb") as fh:
                atomic_write(os.path.join(vd, "model.onnx.sig"), fh.read())
        m = dict(manifest)
        m.update(version=n, artifact_sha256=sha256_file(os.path.join(vd, "model.onnx")), state="candidate", created=time.time(), history=[["candidate", time.time(), "created"]],
                 approval=None, shadow_report_sha256=None, gate=None)
        _jw(os.path.join(vd, "manifest.json"), m)
        self.audit("candidate", version=n)
        return n

    def _save(self, n, m):
        _jw(os.path.join(self.vdir(n), "manifest.json"), m)

    def transition(self, n, state, why=""):
        m = self.manifest(n)
        if state not in EDGES.get(m["state"], ()):
            raise LifecycleError("%s -> %s is not allowed" % (m["state"], state))
        m["state"] = state
        m["history"].append([state, time.time(), why])
        self._save(n, m)
        self.audit("transition", version=n, state=state, why=why)
        return m

    # -------------------------------------------------------------- shadow and approval
    def start_shadow(self, n):
        self.transition(n, "shadow", "shadow evaluation started")
        self.set_mode("shadow_candidate", "lifecycle") if self.mode() == "legacy_active" else None

    def record_shadow(self, n, report: dict, gate: dict):
        m = self.manifest(n)
        if m["state"] != "shadow":
            raise LifecycleError("shadow results can only be recorded for a model in shadow")
        m["shadow_report_sha256"] = hashlib.sha256(json.dumps(report, sort_keys=True).encode()).hexdigest()
        m["gate"] = gate
        self._save(n, m)

    def approve(self, n, approval: dict, approver_signature_hex: str, approvers_path):
        """approval = {approver, scope, ts, reason}. The signature is Ed25519 over canonical JSON of {approval, artifact_sha256, gate, version}."""
        m = self.manifest(n)
        if m["state"] != "shadow":
            raise LifecycleError("only a model that went through shadow can be approved")
        if not (m.get("gate") or {}).get("pass") or not m.get("shadow_report_sha256"):
            raise LifecycleError("the shadow gate has not passed: no approval")
        for k in ("approver", "scope", "ts"):
            if not approval.get(k):
                raise LifecycleError("approval needs %s" % k)
        body = approval_body(m, approval)
        verify_approval(approvers_path, approval["approver"], body, approver_signature_hex)
        m["approval"] = dict(approval, signature=approver_signature_hex)
        self._save(n, m)
        self.transition(n, "approved", "approved by %s for %s" % (approval["approver"], approval["scope"]))

    # -------------------------------------------------------------- activation
    def activate(self, n, *, verifier, runtime_schema_id, approvers_path):
        """verifier(artifact_path) -> signed manifest dict {sha256, model_version?}; raises on a bad signature or hash. Everything fails closed."""
        if self.mode() == "disabled":
            raise LifecycleError("the registry is disabled (kill switch): re-enable it deliberately first")
        m = self.manifest(n)
        if m["state"] != "approved":
            raise LifecycleError("only an approved model can be activated (state is %s)" % m["state"])
        art = os.path.join(self.vdir(n), "model.onnx")
        if sha256_file(art) != m["artifact_sha256"]:
            raise LifecycleError("artifact hash differs from its manifest")
        if m["feature_schema_id"] != runtime_schema_id:
            raise LifecycleError("model schema %s cannot run against runtime schema %s" % (m["feature_schema_id"], runtime_schema_id))
        signed = verifier(art)
        if signed.get("sha256") != m["artifact_sha256"]:
            raise LifecycleError("signed hash differs from the artifact")
        sv = signed.get("model_version")
        if sv is None or int(sv) != int(n):
            raise LifecycleError("signed model_version (%s) must equal the registry version (%s)" % (sv, n))
        if int(n) < self.floor():
            raise LifecycleError("version %s is below the accepted floor %s: rollback refused" % (n, self.floor()))
        ap = m.get("approval") or {}
        verify_approval(approvers_path, ap.get("approver"), approval_body(m, {k: v for k, v in ap.items() if k != "signature"}), ap.get("signature", ""))
        previous = self.active()
        # 1. the floor first: if this cannot be written the pointer must not move
        try:
            _jw(self.p("floor.json"), {"highest": max(self.floor(), int(n)), "t": time.time()})
        except OSError as ex:
            raise LifecycleError("could not record the anti-rollback floor (%s): activation refused" % ex)
        # 2. keep the old one as known good BEFORE the switch, then switch atomically
        if previous:
            _jw(self.p("known_good.json"), previous)
        _jw(self.p("active.json"), {"version": int(n), "sha256": m["artifact_sha256"], "activated": time.time(), "approver": ap.get("approver")})
        self.transition(n, "active", "activated")
        if previous and previous["version"] != n:
            self.transition(previous["version"], "retired", "replaced by %d" % n)
        self.set_mode("approved_active", "lifecycle")
        return n

    def rollback(self, *, verifier, signer, runtime_schema_id):
        """Reinstall the last known-good model. Verifies it first, then signs it again as the NEXT version (verified by `verifier`) and switches to it."""
        kg = _jr(self.p("known_good.json"), {})
        if not kg:
            raise LifecycleError("no known-good model to roll back to")
        src_v = int(kg["version"])
        sm = self.manifest(src_v)
        src = os.path.join(self.vdir(src_v), "model.onnx")
        if sha256_file(src) != sm["artifact_sha256"] or sm["artifact_sha256"] != kg["sha256"]:
            raise LifecycleError("the known-good artifact no longer matches its recorded hash: rollback refused")
        if sm["feature_schema_id"] != runtime_schema_id:
            raise LifecycleError("known-good schema is not compatible with the runtime")
        verifier(src)                                    # it must still be validly signed before we trust it as a source
        cur = self.active()
        new_v = max(self.versions() + [self.floor()]) + 1
        vd = self.vdir(new_v)
        os.makedirs(vd, exist_ok=False)
        with open(src, "rb") as fh:
            atomic_write(os.path.join(vd, "model.onnx"), fh.read())
        signer(os.path.join(vd, "model.onnx"), new_v)
        signed = verifier(os.path.join(vd, "model.onnx"))
        if signed.get("sha256") != sm["artifact_sha256"] or int(signed.get("model_version", -1)) != new_v:
            raise LifecycleError("re-signed rollback copy did not verify: nothing changed")
        m = dict(sm, version=new_v, state="active", created=time.time(), history=sm["history"] + [["active", time.time(), "rollback copy of v%d" % src_v]],
                 rolled_back_from=cur["version"] if cur else None, rollback_of=src_v)
        _jw(os.path.join(vd, "manifest.json"), m)
        try:
            _jw(self.p("floor.json"), {"highest": new_v, "t": time.time()})
        except OSError as ex:
            raise LifecycleError("could not record the anti-rollback floor (%s): rollback refused" % ex)
        _jw(self.p("active.json"), {"version": new_v, "sha256": m["artifact_sha256"], "activated": time.time(), "approver": "rollback"})
        _jw(self.p("known_good.json"), {"version": src_v, "sha256": sm["artifact_sha256"], "activated": time.time()})
        if cur:
            self.transition(cur["version"], "retired", "rolled back")
        self.audit("rollback", to_copy_of=src_v, new_version=new_v)
        return new_v


# ------------------------------------------------------------------ approval and signature helpers
def approval_body(manifest, approval):
    return json.dumps({"approval": {k: approval[k] for k in sorted(approval) if k != "signature"}, "artifact_sha256": manifest["artifact_sha256"],
                       "gate": manifest.get("gate"), "version": manifest["version"]}, sort_keys=True).encode()


def verify_approval(approvers_path, approver, body: bytes, sig_hex):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    try:
        approvers = _jr(approvers_path)
        pem = approvers["approvers"][approver].encode()
        key = serialization.load_pem_public_key(pem)
        key.verify(bytes.fromhex(sig_hex), body)
    except (KeyError, TypeError, ValueError, OSError, InvalidSignature, FileNotFoundError):
        raise LifecycleError("approval is not signed by a listed approver")


def ed25519_verifier(pub_pem_path):
    """Pure check of the same .sig bundle inference.signing writes (no anti-rollback side effects: the registry owns the floor)."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization

    def verify(model_path):
        try:
            with open(pub_pem_path, "rb") as fh:
                pub = serialization.load_pem_public_key(fh.read())
            with open(model_path + ".sig", encoding="utf-8") as fh:
                bundle = json.load(fh)
            man = bundle["manifest"]
            pub.verify(bytes.fromhex(bundle["signature"]), json.dumps(man, sort_keys=True).encode())
        except (OSError, KeyError, ValueError, InvalidSignature) as ex:
            raise LifecycleError("signature check failed (%s)" % type(ex).__name__)
        if sha256_file(model_path) != man.get("sha256"):
            raise LifecycleError("signed hash does not match the file")
        return man
    return verify


def ed25519_signer(priv_pem_path):
    """For tests and for the release machine. CI passes a THROWAWAY key; production keys never come near this repository or CI."""
    from cryptography.hazmat.primitives import serialization

    def sign(model_path, version):
        with open(priv_pem_path, "rb") as fh:
            key = serialization.load_pem_private_key(fh.read(), password=None)
        man = {"model_path": os.path.basename(model_path), "sha256": sha256_file(model_path), "size_bytes": os.path.getsize(model_path), "version": "0.1.0", "model_version": int(version)}
        sig = key.sign(json.dumps(man, sort_keys=True).encode())
        atomic_write(model_path + ".sig", json.dumps({"manifest": man, "signature": sig.hex()}, indent=2).encode())
    return sign
