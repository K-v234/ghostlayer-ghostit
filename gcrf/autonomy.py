"""Bounded autonomy for isolation: GCRF may approve ITS OWN proposal, but only inside a signed, narrow, expiring envelope.

Off unless GCRF_AUTONOMY=on. Even then an approval is made only when ALL hold:
  * a policy file (GCRF_AUTONOMY_FILE) carries valid signatures from two different approvers listed in GCRF_AUTONOMY_TRUST;
  * one entry names this exact tenant AND this exact endpoint (no wildcards), the action isolate_network, and has not expired
    (lifetime at most 30 days, owner and reason required);
  * the proposal came from an incident (not an operator or the engine), its severity and confidence meet the entry's minimums, and the
    history advice is not 'noisy';
  * the entry's per-hour limit is not used up (counted from the proposals GCRF approved itself);
  * the kill switch is off: the file GCRF_AUTONOMY_KILL (default /run/gcrf/autonomy.off) does not exist, and GCRF_AUTONOMY is still on.
Every auto-approval goes through isolation_desk.approve as the user 'gcrf-autonomy', so the audit trail, expiry, tenant command policy and the
fencing/deadline of the isolation itself all apply unchanged. The isolation still ends by its own deadline. A bad, older (lower serial) or unreadable
policy file keeps the previous policy; no file means no autonomy. Simulation mode still only records what would have happened.
File: {"policy": {"version": 1, "serial": N, "entries": [{id, tenant, endpoint, action, min_severity, min_confidence, max_per_hour, owner, reason, created, expires}]},
       "approvals": [{"signer": name, "sig": hex}]}   signature: Ed25519 over b"ghostit-autonomy-v1\\n" + canonical JSON of `policy`.
Keys: make them with `python -m detection.suppression keygen KEY SIGNER TRUST.json` (same format) but use a SEPARATE trust file for autonomy.
Sign / check:  python -m gcrf.autonomy sign POLICY.json KEY SIGNER   |   python -m gcrf.autonomy verify POLICY.json TRUST.json
"""
import json
import logging
import os
import time
from datetime import datetime, timezone

log = logging.getLogger("gcrf.autonomy")
PREFIX = b"ghostit-autonomy-v1\n"
WHO = "gcrf-autonomy"
SEVS = ["info", "low", "medium", "high", "critical"]
MAX_DAYS = 30
MIN_APPROVERS = 2
ENTRY_KEYS = {"id", "tenant", "endpoint", "action", "min_severity", "min_confidence", "max_per_hour", "owner", "reason", "created", "expires"}


def canonical(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _t(s):
    return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()


def entry_problem(e):
    if not isinstance(e, dict) or set(e) - ENTRY_KEYS:
        return "unknown fields"
    for k in ("id", "tenant", "endpoint", "action", "owner", "reason", "created", "expires"):
        if not isinstance(e.get(k), str) or not e[k].strip():
            return "%s is required" % k
    if "*" in e["tenant"] or "*" in e["endpoint"]:
        return "tenant and endpoint must be exact"
    if e["action"] != "isolate_network":
        return "only isolate_network can be automatic"
    if e.get("min_severity", "critical") not in SEVS[3:]:
        return "min_severity must be high or critical"
    c = e.get("min_confidence", 0.8)
    if isinstance(c, bool) or not isinstance(c, (int, float)) or not 0.5 <= c <= 1:
        return "min_confidence must be between 0.5 and 1"
    m = e.get("max_per_hour", 1)
    if isinstance(m, bool) or not isinstance(m, int) or not 1 <= m <= 5:
        return "max_per_hour must be 1 to 5"
    try:
        a, b = _t(e["created"]), _t(e["expires"])
    except ValueError:
        return "created/expires must look like 2026-12-22T00:00:00Z"
    if b <= a or b - a > MAX_DAYS * 86400:
        return "lifetime must be positive and at most %d days" % MAX_DAYS
    return None


def verify_document(doc, trust):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if not isinstance(doc, dict) or not isinstance(doc.get("policy"), dict) or not isinstance(doc.get("approvals"), list):
        return None, "not an autonomy policy file"
    pol = doc["policy"]
    if pol.get("version") != 1 or not isinstance(pol.get("serial"), int) or not isinstance(pol.get("entries"), list):
        return None, "bad policy header"
    data = PREFIX + canonical(pol).encode()
    good = set()
    for a in doc["approvals"]:
        try:
            k = trust.get(a["signer"])
            if not isinstance(k, dict) or str(k.get("revoked", "")).lower() == "true":
                continue
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(k["ed25519"])).verify(bytes.fromhex(a["sig"]), data)
            good.add(a["signer"])
        except (InvalidSignature, KeyError, ValueError, TypeError, AttributeError):
            continue
    if len(good) < MIN_APPROVERS:
        return None, "needs %d valid approvals from different approvers, has %d" % (MIN_APPROVERS, len(good))
    return pol, None


class FloorError(Exception):
    """The stored serial floor cannot be trusted (unreadable, corrupt). The policy must not be applied."""


def _write_floor(path, serial):
    """Durable and atomic: a half-written floor must never replace a good one. Raises OSError when it cannot be stored."""
    d = os.path.dirname(path) or "."
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, str(serial).encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    dfd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


class Policy:
    """The signed autonomy policy in force. Fails CLOSED: whenever the policy cannot be fully verified right now (file or trust file
    unreadable, trust changed so that approvals no longer verify, a serial below the highest accepted, a floor that cannot be read or
    stored), no entries are active and nothing is approved automatically. Re-checked whenever the policy file OR the trust file changes."""

    def __init__(self, path, trust_path, state_path=None, clock=time.time):
        self.path, self.trust_path, self.state_path, self.clock = path, trust_path, state_path, clock
        self.entries, self.serial, self._seen = [], 0, None

    def _floor(self):
        """The highest serial ever accepted. No state file configured: 0 (tests only; production always sets one). A file that does not
        exist yet is the first run: 0. A file that exists but cannot be read or parsed is NOT zero: it raises FloorError."""
        if not self.state_path:
            return 0
        try:
            with open(self.state_path) as f:
                v = int(f.read().strip())
        except FileNotFoundError:
            return 0
        except (OSError, ValueError, TypeError) as e:
            raise FloorError("serial floor %s is unreadable or corrupt (%s)" % (self.state_path, e))
        if v < 0:
            raise FloorError("serial floor %s holds a negative number" % self.state_path)
        return v

    def _stamp(self):
        out = []
        for p in (self.path, self.trust_path):
            try:
                st = os.stat(p)
                out.append((st.st_mtime_ns, st.st_size, st.st_ino))
            except OSError:
                out.append(None)
        return tuple(out)

    def _off(self, why):
        if self.entries:
            log.error("autonomy ended: %s", why)
        else:
            log.error("autonomy policy not applied: %s", why)
        self.entries = []

    def reload(self):
        sig = self._stamp()
        if sig == self._seen:
            return
        self._seen = sig
        if sig[0] is None:                      # file removed: autonomy ends at once
            self.entries = []
            return
        try:
            doc, trust = json.load(open(self.path)), json.load(open(self.trust_path))
        except (OSError, ValueError) as e:
            return self._off("cannot read the policy or its trust file (%s)" % e)
        pol, why = verify_document(doc, trust)  # trust is re-read on every change, so a revoked approver ends the policy now
        if why:
            return self._off(why)
        try:
            floor = self._floor()
        except FloorError as e:
            return self._off(str(e))
        if pol["serial"] < max(floor, self.serial):
            return self._off("serial %d is older than the highest accepted" % pol["serial"])
        ok = []
        for e in pol["entries"]:
            bad = entry_problem(e)
            if bad:
                log.error("autonomy entry %r ignored: %s", e.get("id") if isinstance(e, dict) else "?", bad)
            else:
                ok.append(dict(e, _a=_t(e["created"]), _b=_t(e["expires"])))
        if self.state_path and pol["serial"] > floor:
            try:
                _write_floor(self.state_path, pol["serial"])      # stored BEFORE the policy is activated
            except OSError as e:
                return self._off("cannot store the serial floor at %s (%s): not activating without rollback protection" % (self.state_path, e))
        self.entries, self.serial = ok, pol["serial"]
        log.warning("autonomy policy loaded: serial %d, %d entries", self.serial, len(ok))

    def entry_for(self, tenant, endpoint):
        now = self.clock()
        for e in self.entries:
            if e["tenant"] == tenant and e["endpoint"] == endpoint and e["_a"] <= now < e["_b"]:
                return e
        return None


def enabled(env=None):
    e = os.environ if env is None else env
    return e.get("GCRF_AUTONOMY", "off").strip().lower() == "on" and not os.path.exists(e.get("GCRF_AUTONOMY_KILL", "/run/gcrf/autonomy.off"))


def decide(entry, proposal, approved_last_hour):
    """(True, note) or (False, reason). Pure: no database, no clock."""
    if entry is None:
        return False, "no policy entry for this endpoint"
    if proposal.get("source") != "incident":
        return False, "only incident proposals can be automatic"
    ev = proposal.get("evidence") or {}
    sev = proposal.get("severity") or ""
    if sev not in SEVS or SEVS.index(sev) < SEVS.index(entry.get("min_severity", "critical")):
        return False, "severity %r is below the entry's minimum" % sev
    conf = ev.get("confidence")
    if isinstance(conf, bool) or not isinstance(conf, (int, float)) or conf < entry.get("min_confidence", 0.8):
        return False, "confidence %r is below the entry's minimum" % (conf,)
    adv = (ev.get("history") or {}).get("advice")
    if adv == "noisy":
        return False, "history says this kind of case is usually a false alarm"
    if approved_last_hour >= entry.get("max_per_hour", 1):
        return False, "the per-hour limit of this entry is used up"
    return True, "automatic under policy entry %s (owner %s): severity %s, confidence %s" % (entry["id"], entry["owner"], sev, conf)


def cycle(policy, desk, connect):
    """Approve eligible pending proposals. Returns how many. Never raises."""
    if not enabled():
        return 0
    n = 0
    try:
        policy.reload()
        with connect() as c:
            pend = c.execute("SELECT * FROM isolation_proposals WHERE status = 'pending' ORDER BY created_at").fetchall()
        for p in pend:
            e = policy.entry_for(p["tenant_id"], p["endpoint_id"])
            if e is None:
                continue
            with connect() as c:
                used = c.execute("SELECT count(*) n FROM isolation_proposals WHERE tenant_id = %s AND endpoint_id = %s AND decided_by = %s "
                                 "AND decided_at > now() - interval '1 hour'", (p["tenant_id"], p["endpoint_id"], WHO)).fetchone()["n"]
            ok, note = decide(e, p, used)
            if not ok:
                log.info("autonomy: proposal %s stays with a human: %s", str(p["proposal_id"])[:8], note)
                continue
            if not enabled():                   # the kill switch is checked again right before acting
                break
            try:
                desk.approve(p["proposal_id"], WHO, note)
                n += 1
                log.critical("GCRF AUTONOMY approved isolation of %s/%s: %s", p["tenant_id"], p["endpoint_id"], note)
            except Exception as ex:
                log.warning("autonomy: approval refused for %s: %s", str(p["proposal_id"])[:8], ex)
    except Exception as ex:
        log.error("autonomy cycle failed (nothing approved): %s", ex)
    return n


def main(argv=None):
    import sys
    a = argv if argv is not None else sys.argv[1:]
    if len(a) == 4 and a[0] == "sign":
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        doc = json.load(open(a[1]))
        doc.setdefault("approvals", [])
        sig = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(open(a[2]).read().strip())).sign(PREFIX + canonical(doc["policy"]).encode()).hex()
        doc["approvals"] = [x for x in doc["approvals"] if x.get("signer") != a[3]] + [{"signer": a[3], "sig": sig}]
        json.dump(doc, open(a[1], "w"), indent=2, sort_keys=True)
        print("approval by %s added (%d in the file)" % (a[3], len(doc["approvals"])))
    elif len(a) == 3 and a[0] == "verify":
        pol, why = verify_document(json.load(open(a[1])), json.load(open(a[2])))
        if why:
            sys.exit("NOT VALID: " + why)
        for e in pol["entries"]:
            print(e.get("id"), "ignored: " + entry_problem(e) if entry_problem(e) else "ok")
        print("VALID: serial %d, %d entries" % (pol["serial"], len(pol["entries"])))
    else:
        sys.exit("usage: sign POLICY KEY SIGNER | verify POLICY TRUST")


if __name__ == "__main__":
    main()
