"""Tenant suppression policy: a signed, expiring list of alerts that are KNOWN to be harmless for one tenant.

An alert that matches an entry is NOT dropped. It is published like any other alert with three extra fields (`suppressed`, `suppressed_by`,
`suppressed_reason`), so it stays stored, searchable and countable, and consumers that open incidents or propose isolation skip the marked ones.

Safety rules (all enforced here, not by convention):
  * The file must carry valid signatures from at least TWO different approvers whose public keys are in the approver trust file
    (GHOST_SUPPRESSION_TRUST). One person cannot change what the platform stays quiet about. No file, bad file or bad signature: nothing is suppressed.
  * Every entry names its tenant, one exact rule, an owner, a reason and an expiry (at most 90 days after `created`). No wildcards in tenant or rule.
    A narrowing field (`machine`, `file_contains`, `file_prefix`) is allowed but never widens the match.
  * Some rules can never be suppressed (ransomware, canary and honeypot hits, log tampering, credential theft, telemetry loss): they are skipped
    with a log line even if signed.
  * A policy with a lower serial than the highest this host has accepted is refused (an old signed file cannot be put back).
  * A broken edit keeps the previous policy in force; an expired entry stops matching by itself.
Signature: Ed25519 over  b"ghostit-suppression-v1\\n" + canonical JSON of the `policy` object.
File:  {"policy": {"version": 1, "serial": N, "entries": [ ... ]}, "approvals": [{"signer": "alice", "sig": "<hex>"}, ...]}
CLI:   python -m detection.suppression keygen|sign|verify   (see main())
"""
import json
import logging
import os
import sys
import time
from datetime import datetime, timezone

log = logging.getLogger("suppression")

PREFIX = b"ghostit-suppression-v1\n"
MAX_DAYS = 90
MIN_APPROVERS = 2
# a rule whose id contains one of these can never be suppressed
NEVER_MARKERS = ("RANSOM", "C15", "CANARY", "HONEYPOT", "TAMPER", "CREDENTIAL", "SHED", "TELEMETRY", "EXFIL", "C20")
ENTRY_KEYS = {"id", "tenant", "rule", "machine", "file_contains", "file_prefix", "owner", "reason", "created", "expires"}


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _t(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def never_suppressible(rule):
    r = (rule or "").upper()
    return any(m in r for m in NEVER_MARKERS)


def _entry_problem(e):
    if not isinstance(e, dict) or set(e) - ENTRY_KEYS:
        return "unknown or missing fields"
    for k in ("id", "tenant", "rule", "owner", "reason", "created", "expires"):
        if not isinstance(e.get(k), str) or not e[k].strip():
            return "%s is required" % k
    if "*" in e["tenant"] or "*" in e["rule"] or e["tenant"] in ("", "default-all"):
        return "tenant and rule must be exact (no wildcard)"
    for k in ("machine", "file_contains", "file_prefix"):
        if k in e and (not isinstance(e[k], str) or "*" in e[k] or len(e[k]) < (6 if k != "machine" else 1)):
            return "%s is too short or has a wildcard" % k
    try:
        c, x = _t(e["created"]), _t(e["expires"])
    except ValueError:
        return "created/expires must look like 2026-12-22T00:00:00Z"
    if x <= c or x - c > MAX_DAYS * 86400:
        return "lifetime must be positive and at most %d days" % MAX_DAYS
    if never_suppressible(e["rule"]):
        return "rule %s can never be suppressed" % e["rule"]
    return None


def verify_document(doc, trust, min_approvers=MIN_APPROVERS):
    """(policy dict, None) or (None, reason). `trust` = {signer: {"ed25519": hex public key}}."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not isinstance(doc, dict) or not isinstance(doc.get("policy"), dict) or not isinstance(doc.get("approvals"), list):
        return None, "not a suppression file"
    policy = doc["policy"]
    if policy.get("version") != 1 or not isinstance(policy.get("serial"), int) or not isinstance(policy.get("entries"), list):
        return None, "bad policy header"
    data = PREFIX + canonical(policy).encode()
    good = set()
    for a in doc["approvals"]:
        try:
            who, keys = a["signer"], trust.get(a["signer"])
            if not isinstance(keys, dict) or str(keys.get("revoked", "")).lower() == "true":
                continue
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(keys["ed25519"])).verify(bytes.fromhex(a["sig"]), data)
            good.add(who)
        except (InvalidSignature, KeyError, ValueError, TypeError, AttributeError):
            continue
    if len(good) < min_approvers:
        return None, "needs %d valid approvals from different approvers, has %d" % (min_approvers, len(good))
    return policy, None


class SuppressionPolicy:
    def __init__(self, path=None, trust_path=None, state_path=None, clock=time.time):
        self.path, self.trust_path, self.state_path, self.clock = path, trust_path, state_path, clock
        self.entries, self.serial, self._seen, self.stats = [], 0, None, {"marked": 0}

    @classmethod
    def from_env(cls):
        p = os.environ.get("GHOST_SUPPRESSION_FILE")
        if not p:
            return None
        return cls(p, os.environ.get("GHOST_SUPPRESSION_TRUST", "/etc/ghostit/suppression_trust.json"),
                   os.environ.get("GHOST_SUPPRESSION_STATE", "/data/suppression_serial"))

    def _floor(self):
        try:
            return int(open(self.state_path).read().strip())
        except (OSError, ValueError, TypeError):
            return 0

    def _set_floor(self, n):
        if not self.state_path:
            return
        try:
            with open(self.state_path, "w") as f:
                f.write(str(n))
        except OSError as e:
            log.warning("cannot persist the suppression serial floor: %s", e)

    def reload(self):
        """Pick up an edited file. Anything wrong keeps the previous policy and logs why."""
        try:
            st = os.stat(self.path)
        except OSError:
            return
        sig = (st.st_mtime_ns, st.st_size)
        if sig == self._seen:
            return
        self._seen = sig
        try:
            doc = json.load(open(self.path))
            trust = json.load(open(self.trust_path))
        except (OSError, ValueError) as e:
            log.error("suppression policy not applied (cannot read): %s", e)
            return
        policy, why = verify_document(doc, trust)
        if why:
            log.error("suppression policy not applied: %s", why)
            return
        floor = max(self._floor(), self.serial)
        if policy["serial"] < floor:
            log.error("suppression policy not applied: serial %d is older than the highest accepted (%d)", policy["serial"], floor)
            return
        ok = []
        for e in policy["entries"]:
            bad = _entry_problem(e)
            if bad:
                log.error("suppression entry %r ignored: %s", e.get("id") if isinstance(e, dict) else "?", bad)
            else:
                ok.append(dict(e, _exp=_t(e["expires"]), _from=_t(e["created"])))
        self.entries, self.serial = ok, policy["serial"]
        self._set_floor(policy["serial"])
        log.info("suppression policy loaded: serial %d, %d entries", self.serial, len(ok))

    @staticmethod
    def rule_of(alert):
        r = alert.get("rule") or alert.get("rule_id") or alert.get("comm") or ""
        return r.replace("detection:", "", 1)

    def match(self, alert):
        now = self.clock()
        rule, tenant = self.rule_of(alert), alert.get("customer_id") or ""
        if not rule or not tenant or never_suppressible(rule):
            return None
        f = alert.get("file") or ""
        for e in self.entries:
            if e["tenant"] != tenant or e["rule"] != rule or not (e["_from"] <= now < e["_exp"]):
                continue
            if "machine" in e and e["machine"] not in (alert.get("machine_id"), alert.get("host")):
                continue
            if "file_contains" in e and e["file_contains"] not in f:
                continue
            if "file_prefix" in e and not f.startswith(e["file_prefix"]):
                continue
            return e
        return None

    def apply(self, alert):
        """The alert, marked when it matches. Never drops, never raises."""
        try:
            self.reload()
            e = self.match(alert)
            if not e:
                return alert
            self.stats["marked"] += 1
            return dict(alert, suppressed=True, suppressed_by=e["id"], suppressed_reason=e["reason"][:200])
        except Exception as ex:  # a fault here must never lose an alert
            log.error("suppression check failed, alert passes unmarked: %s", ex)
            return alert


# ---- command line: approvers sign a policy file; the platform only verifies --------------------------------------------------------------
def _cli_keygen(out_key, signer, trust_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    if os.path.exists(out_key):
        sys.exit("refusing to overwrite %s" % out_key)
    k = Ed25519PrivateKey.generate()
    raw = k.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    with os.fdopen(os.open(out_key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        f.write(raw.hex() + "\n")
    trust = json.load(open(trust_path)) if os.path.exists(trust_path) else {}
    trust[signer] = {"ed25519": pub.hex()}
    json.dump(trust, open(trust_path, "w"), indent=2, sort_keys=True)
    print("private key written to %s (keep it with its owner only); public key added to %s as %r" % (out_key, trust_path, signer))


def _cli_sign(doc_path, key_path, signer):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    doc = json.load(open(doc_path))
    doc.setdefault("approvals", [])
    data = PREFIX + canonical(doc["policy"]).encode()
    sig = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(open(key_path).read().strip())).sign(data).hex()
    doc["approvals"] = [a for a in doc["approvals"] if a.get("signer") != signer] + [{"signer": signer, "sig": sig}]
    json.dump(doc, open(doc_path, "w"), indent=2, sort_keys=True)
    print("approval by %s added (%d approvals in the file)" % (signer, len(doc["approvals"])))


def _cli_verify(doc_path, trust_path):
    policy, why = verify_document(json.load(open(doc_path)), json.load(open(trust_path)))
    if why:
        sys.exit("NOT VALID: " + why)
    for e in policy["entries"]:
        print(e.get("id"), "ignored: " + _entry_problem(e) if _entry_problem(e) else "ok")
    print("VALID: serial %d, %d entries" % (policy["serial"], len(policy["entries"])))


def main(argv=None):
    a = argv if argv is not None else sys.argv[1:]
    if len(a) == 4 and a[0] == "keygen":
        _cli_keygen(a[1], a[2], a[3])
    elif len(a) == 4 and a[0] == "sign":
        _cli_sign(a[1], a[2], a[3])
    elif len(a) == 3 and a[0] == "verify":
        _cli_verify(a[1], a[2])
    else:
        sys.exit("usage: keygen <key-out> <signer> <trust.json> | sign <policy.json> <key> <signer> | verify <policy.json> <trust.json>")


if __name__ == "__main__":
    main()
