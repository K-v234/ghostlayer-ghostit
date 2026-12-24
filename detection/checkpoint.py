"""Checkpointed detector state.

Six pieces of in-memory detector state are written to PostgreSQL (table detector_state) every
CHECKPOINT_INTERVAL seconds when they changed, and on SIGTERM, and are loaded when the engine starts:

  ransomware  EMA/variance/sample count of each ransomware feature (the learned baseline)
  chains      active attack chains (so a restart does not cut a kill chain in two)
  pid_comm    pid -> process-name cache (order kept: it is evicted first-in-first-out)
  t1110       failed-login timestamps per source IP
  c9          per-program exec-memory baselines (a program's normal is a fixed property: no expiry)
  fanout      C21 internal fan-out: peers, ports and last alert per (host, pid), so a restart keeps the window

Rules: the detection loop never waits on or fails because of the database. Any store error is logged,
trips a backoff, and detection carries on. An empty component is never written, so a failed load can
not overwrite a good checkpoint with nothing. Stale state is dropped on load: chains older than twice
their own timeout, caches older than their useful life. Redpanda consumer offsets are committed
by the consumer group at the broker, so they are not part of this checkpoint.
"""
import hashlib
import json
import logging
import math
import os
import sys
import time
from collections import deque

log = logging.getLogger("checkpoint")

PID_MAX_AGE = 600.0        # a pid->comm map older than this may name reused pids
FAIL_MAX_AGE = 900.0       # failed-login windows older than this are worthless
MAX_FAIL_IPS = 5000
MAX_FAILS_PER_IP = 100


def _num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool) and math.isfinite(x)


# ---- ransomware EMA baselines -------------------------------------------------------------------
def _dump_ransomware(eng):
    out = {}
    for f, t in eng._ransomware.trackers.items():
        if t.n and (t.ema is None or _num(t.ema)) and _num(t.var):
            out[f] = {"ema": t.ema, "var": t.var, "n": int(t.n)}
    return out


def _restore_ransomware(eng, payload, age_s, now):
    n = 0
    for f, s in (payload or {}).items():
        t = eng._ransomware.trackers.get(f)
        if t is None or not isinstance(s, dict):
            continue
        ema, var, cnt = s.get("ema"), s.get("var"), s.get("n")
        if not (ema is None or _num(ema)) or not _num(var) or var < 0 or not _num(cnt) or cnt < 0:
            continue
        t.ema, t.var, t.n = ema, float(var), int(cnt)
        n += 1
    return n


# ---- attack chains ---------------------------------------------------------------------------------
def _dump_chains(eng):
    out = []
    for c in eng.chain_tracker.chains.values():
        out.append({"chain_id": c.chain_id, "started_at": c.started_at, "entity": c.entity,
                    "events": [{"rule_id": e.rule_id, "title": e.title, "tactic": e.tactic,
                                "technique": e.technique, "stage": int(e.stage),
                                "timestamp": e.timestamp, "confidence": int(e.confidence)}
                               for e in c.events]})
    return out


def _restore_chains(eng, payload, age_s, now):
    from detection.chain_tracker import AttackChain, ChainEvent, CHAIN_TIMEOUT
    from detection.mitre import KillChainStage
    n = 0
    for c in payload or []:
        try:
            events = [ChainEvent(rule_id=str(e["rule_id"]), title=str(e["title"]), tactic=str(e["tactic"]),
                                 technique=str(e["technique"]), stage=KillChainStage(int(e["stage"])),
                                 timestamp=float(e["timestamp"]), confidence=int(e["confidence"]))
                      for e in c["events"]]
            if not events or now - events[-1].timestamp > 2 * CHAIN_TIMEOUT:
                continue
            cid = str(c["chain_id"])
            if cid in eng.chain_tracker.chains:
                continue
            eng.chain_tracker.chains[cid] = AttackChain(chain_id=cid, started_at=float(c["started_at"]),
                                                        events=events, entity=str(c.get("entity", "")))
            n += 1
        except (KeyError, TypeError, ValueError):
            continue
    return n


# ---- pid -> comm cache ---------------------------------------------------------------------------------
def _dump_pid_comm(eng):
    out = []
    for k, c in eng._pid_comm_cache.items():
        k = tuple(k) if isinstance(k, tuple) else ("", "", "", k)      # a legacy bare pid
        out.append([[k[0], k[1], k[2], int(k[3])], c])
    return out


def _restore_pid_comm(eng, payload, age_s, now):
    if age_s > PID_MAX_AGE:
        return 0
    cap = int(getattr(eng, "_PID_CACHE_MAX", 5000))
    pairs = []
    for it in payload or []:
        if not (isinstance(it, list) and len(it) == 2 and isinstance(it[1], str)):
            continue
        k = it[0]
        if _num(k):                                            # older checkpoint: bare pid, no owner
            pairs.append((("", "", "", int(k)), it[1]))
        elif isinstance(k, list) and len(k) == 4 and all(isinstance(x, str) for x in k[:3]) and _num(k[3]):
            pairs.append(((k[0], k[1], k[2], int(k[3])), it[1]))
    for p, c in pairs[-cap:]:
        eng._pid_comm_cache[p] = c
    return len(pairs[-cap:])


# ---- T1110 failure windows -------------------------------------------------------------------------
def _dump_t1110(eng):
    out = {}
    for ip, hist in list(eng._t1110_failures.items())[:MAX_FAIL_IPS]:
        vals = [v for v in hist if _num(v)][-MAX_FAILS_PER_IP:]
        if vals:
            key = ip if isinstance(ip, tuple) else ("", "", ip)    # a legacy bare address
            out["\x1f".join(str(x) for x in key)] = vals
    return out


def _restore_t1110(eng, payload, age_s, now):
    if age_s > FAIL_MAX_AGE:
        return 0
    n = 0
    for ip, hist in (payload or {}).items():
        if not isinstance(hist, list):
            continue
        vals = [v for v in hist if _num(v)][-MAX_FAILS_PER_IP:]
        if vals:
            parts = str(ip).split("\x1f")
            key = tuple(parts) if len(parts) == 3 else ("", "", str(ip))   # older checkpoint: bare address
            eng._t1110_failures.setdefault(key, []).extend(vals)
            n += 1
    return n


# ---- C9 per-program exec-memory baselines ------------------------------------------------------------
C9_MAX_COMMS = 2000
C9_MAX_SAMPLES = 500


def _dump_c9(eng):
    mx = getattr(eng, "_memory_exploit", None)
    samples = getattr(mx, "_samples", None)
    if not samples:
        return {}
    out = {}
    for comm, dq in list(samples.items())[:C9_MAX_COMMS]:
        vals = [int(v) for v in dq if _num(v) and v > 0][-C9_MAX_SAMPLES:]
        if vals:
            out[str(comm)] = vals
    return out


def _restore_c9(eng, payload, age_s, now):
    """A program's exec-memory behaviour is a fixed property of the program, so its baseline does not expire.
    The samples are restored and the detector's own _learn() recomputes the limit, so the rule stays in one place."""
    mx = getattr(eng, "_memory_exploit", None)
    if mx is None or not isinstance(payload, dict):
        return 0
    mod = sys.modules.get(type(mx).__module__)
    cap = int(getattr(mod, "SAMPLE_CAP", C9_MAX_SAMPLES))
    max_comms = int(getattr(mod, "MAX_COMMS", C9_MAX_COMMS))
    n = 0
    for comm, vals in payload.items():
        if not isinstance(comm, str) or not isinstance(vals, list):
            continue
        clean = [int(v) for v in vals if _num(v) and v > 0][-cap:]
        if not clean:
            continue
        if comm not in mx._samples and len(mx._samples) >= max_comms:
            continue
        s = mx._samples.setdefault(comm, deque(maxlen=cap))
        for v in clean[:-1]:
            s.append(v)
        mx._learn(comm, clean[-1])
        n += 1
    return n


# ---- C21 internal fan-out ------------------------------------------------------------------------------
FANOUT_MAX_KEYS = 2048
FANOUT_MAX_PEERS = 64


def _dump_fanout(eng):
    st = getattr(getattr(eng, "_fanout", None), "_state", None)
    if not st:
        return {}
    out = []
    for key, v in list(st.items())[-FANOUT_MAX_KEYS:]:
        try:
            machine, pid = key
            peers = {str(ip): float(t) for ip, t in list(v["peers"].items())[-FANOUT_MAX_PEERS:] if _num(t)}
            alerted = v.get("alerted")
            alerted = float(alerted) if _num(alerted) else None
            if not peers and alerted is None:
                continue
            last = v.get("last")
            last = float(last) if _num(last) else max(list(peers.values()) + ([alerted] if alerted is not None else []))
            out.append([str(machine), int(pid), peers, sorted(int(p) for p in v["ports"] if _num(p)), alerted, last])
        except Exception:
            continue
    return {"entries": out} if out else {}


def _restore_fanout(eng, payload, age_s, now):
    """Peers older than the detector's own window are dropped, so a long outage restores nothing."""
    fo = getattr(eng, "_fanout", None)
    st = getattr(fo, "_state", None)
    if fo is None or st is None or not isinstance(payload, dict):
        return 0
    entries = payload.get("entries")
    if not isinstance(entries, list):
        return 0
    window = float(getattr(fo, "window_sec", 3600))
    if age_s > window:
        return 0
    mod = sys.modules.get(type(fo).__module__)
    max_keys = int(getattr(mod, "MAX_KEYS", FANOUT_MAX_KEYS))
    max_peers = int(getattr(mod, "MAX_PEERS_PER_KEY", FANOUT_MAX_PEERS))
    cutoff = now - window
    n = 0
    for ent in entries:
        try:
            machine, pid, peers, ports, alerted, last = ent
            if not isinstance(machine, str) or isinstance(pid, bool) or not isinstance(pid, int):
                continue
            if not isinstance(peers, dict) or not isinstance(ports, list):
                continue
            keep = {ip: float(t) for ip, t in peers.items() if isinstance(ip, str) and _num(t) and cutoff <= t <= now + 60}
            keep = dict(list(keep.items())[-max_peers:])
            al = float(alerted) if _num(alerted) and cutoff <= alerted <= now + 60 else None
            if not keep and al is None:
                continue
            key = (machine, pid)
            if key in st or len(st) >= max_keys:
                continue
            lv = float(last) if _num(last) and last <= now + 60 else max(list(keep.values()) + ([al] if al is not None else []))
            st[key] = {"peers": keep, "ports": {int(p) for p in ports if _num(p)}, "alerted": al, "last": lv}
            n += 1
        except Exception:
            continue
    return n


COMPONENTS = (
    ("ransomware", 1, _dump_ransomware, _restore_ransomware),
    ("chains", 1, _dump_chains, _restore_chains),
    ("pid_comm", 1, _dump_pid_comm, _restore_pid_comm),
    ("t1110", 1, _dump_t1110, _restore_t1110),
    ("c9", 1, _dump_c9, _restore_c9),
    ("fanout", 1, _dump_fanout, _restore_fanout),
)


class Checkpointer:
    def __init__(self, engine, store=None, interval=None, backoff=60.0, clock=time.time, mono=time.monotonic):
        self.engine = engine
        self._store = store
        self.interval = float(os.environ.get("CHECKPOINT_INTERVAL", "30")) if interval is None else interval
        self.backoff = backoff
        self._clock, self._mono = clock, mono
        self._last = mono()
        self._down_until = 0.0
        self._fp = {}
        # worker groups: GHOST_INSTANCE_ID prefixes the stored row names so workers never overwrite each other
        _iid = os.environ.get("GHOST_INSTANCE_ID", "").strip()
        self._pfx = (_iid + ":") if _iid else ""
        self.stats = {"saved": 0, "skipped_unchanged": 0, "errors": 0, "restored": {}}

    def _s(self):
        if self._store is None:
            import detector_state
            self._store = detector_state
        return self._store

    def _fail(self, what, e):
        self.stats["errors"] += 1
        self._down_until = self._mono() + self.backoff
        log.error("checkpoint %s failed (detection continues, retry in %ds): %s", what, int(self.backoff), e)

    def load(self):
        """Restore whatever the last run saved. Never raises. Returns {component: count or reason}."""
        res = {}
        try:
            rows = self._s().load_all()
        except Exception as e:
            self._fail("load", e)
            return {"error": str(e)}
        now = self._clock()
        for name, version, _dump, restore in COMPONENTS:
            row = rows.get(self._pfx + name)
            if row is None:
                res[name] = "none"
            elif row["version"] != version:
                res[name] = "ignored (version %s)" % row["version"]
            else:
                try:
                    res[name] = restore(self.engine, row["payload"], float(row["age_s"]), now)
                except Exception as e:
                    res[name] = "failed: %s" % e
                    log.error("checkpoint restore of %s failed: %s", name, e)
        self.stats["restored"] = res
        log.info("checkpoint loaded: %s", ", ".join("%s=%s" % kv for kv in res.items()))
        return res

    def maybe_save(self):
        if self._mono() - self._last >= self.interval:
            self.save()

    def save(self, force=False):
        """Write changed, non-empty components in one transaction. Never raises. Returns rows written.
        force=True (shutdown) ignores the interval and the backoff, but still skips unchanged state."""
        self._last = self._mono()
        if not force and self._last < self._down_until:
            return 0
        items, fps = [], {}
        for name, version, dump, _restore in COMPONENTS:
            try:
                payload = dump(self.engine)
            except Exception as e:
                log.error("checkpoint dump of %s failed: %s", name, e)
                continue
            if not payload:
                continue
            fp = hashlib.sha1(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(), usedforsecurity=False).hexdigest()
            if self._fp.get(name) == fp:
                self.stats["skipped_unchanged"] += 1
                continue
            items.append((self._pfx + name, version, payload))
            fps[name] = fp
        if not items:
            return 0
        try:
            n = self._s().save_many(items)
        except Exception as e:
            self._fail("save", e)
            return 0
        self._fp.update(fps)
        self.stats["saved"] += n
        return n
