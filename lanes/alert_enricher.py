"""Asynchronous alert enrichment (blueprint: typed signals are published asynchronously; detection never waits on a slow service).

Consumes ghost.alerts.v1 in its own group and, for each detection alert that carries a MITRE tactic, does what detection used to do inline:
predicts the likely next tactics (GET /predict), checks the earlier prediction for the same process against this tactic
(POST /simulation/check-trajectory) and records the step in the attack replay (POST /replay/record).
Bounded retries, a circuit breaker, a dead-letter file, and offsets committed only after an alert is handled or dead-lettered.
"""
import json
import logging
import os
import liveness
import signal
import sys
import time
import urllib.parse
import urllib.request
from collections import OrderedDict

log = logging.getLogger("alert_enricher")
BASE = os.environ.get("GHOST_PIPELINE_URL", "http://ghostit-sidestores:8000")


def _kafka_sasl():
    """Optional SASL/SCRAM client settings: GHOST_KAFKA_SASL_USER + GHOST_KAFKA_SASL_PASS_FILE (password read from the file).
    Empty when unset, so behaviour is unchanged until credentials are configured."""
    user = os.environ.get("GHOST_KAFKA_SASL_USER")
    if not user:
        return {}
    with open(os.environ["GHOST_KAFKA_SASL_PASS_FILE"]) as fh:
        pw = fh.read().strip()
    ca = os.environ.get("GHOST_KAFKA_CA_FILE")
    conf = {"security.protocol": "SASL_SSL" if ca else "SASL_PLAINTEXT", "sasl.mechanism": "SCRAM-SHA-256",
            "sasl.username": user, "sasl.password": pw}
    if ca:
        conf["ssl.ca.location"] = ca
    return conf


def _tactic(alert):
    for r in alert.get("reasons") or []:
        if isinstance(r, str) and r.startswith("tactic:"):
            return r[len("tactic:"):]
    return None


def _http(method, url, secret, timeout=None):
    timeout = timeout or float(os.environ.get("GHOST_ENRICH_TIMEOUT", "15"))
    req = urllib.request.Request(url, method=method, headers={"X-Internal-Auth": secret})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


class Breaker:
    def __init__(self, threshold=5, cool_s=30.0, clock=time.monotonic):
        self.threshold, self.cool_s, self.clock = threshold, cool_s, clock
        self.fails, self.open_until = 0, 0.0

    def is_open(self):
        return self.clock() < self.open_until

    def ok(self):
        self.fails = 0

    def fail(self):
        self.fails += 1
        if self.fails >= self.threshold:
            self.open_until, self.fails = self.clock() + self.cool_s, 0
            log.error("circuit open for %.0fs: the pipeline service is failing", self.cool_s)


class Enricher:
    def __init__(self, call, dead_path, dead_cap=20 * 1024 * 1024, cache_cap=50000, seen_cap=100000):
        self.call, self.dead_path, self.dead_cap = call, dead_path, dead_cap
        self._prior = OrderedDict()          # pid -> tactics predicted last time
        self._seen = OrderedDict()           # alert_id already enriched (redelivery is harmless)
        self._cache_cap, self._seen_cap = cache_cap, seen_cap
        self.stats = {"enriched": 0, "skipped": 0, "retries": 0, "dead": 0, "dead_dropped": 0}

    def enrich(self, alert, done):
        """Runs the steps not yet in `done`; raises after trying all of them if any failed (so a retry repeats only those)."""
        tactic = _tactic(alert)
        aid = alert.get("alert_id")
        if alert.get("type") != "detection" or not tactic or (aid and aid in self._seen):
            self.stats["skipped"] += 1
            return
        pid = alert.get("pid")
        entity = pid if isinstance(pid, int) and pid > 0 else 0
        comm = str(alert.get("comm") or "")
        rule = comm.split(":", 1)[1] if ":" in comm else comm
        reasons = alert.get("reasons") or []
        title = reasons[1] if len(reasons) > 1 else rule
        errors = []
        if "predict" not in done:
            try:
                pred = self.call("GET", "/predict/" + urllib.parse.quote(tactic))
                nxt = [p["tactic"] for p in (pred.get("predicted_next") or [])]
                if nxt:
                    log.warning("[PREDICT] %s confirmed at tactic=%s -- likely next: %s (kill chain position %s/%s)",
                                rule, tactic, nxt, pred.get("kill_chain_position"), pred.get("kill_chain_total_stages"))
                    if entity:
                        prior = self._prior.get(entity)
                        if prior:
                            q = urllib.parse.urlencode({"predicted": ",".join(prior), "observed": tactic})
                            sim = self.call("POST", "/simulation/check-trajectory?" + q)
                            if sim.get("trajectory_match"):
                                log.warning("[Simulation] TRAJECTORY MATCH for pid %s: %s", entity, sim.get("conclusion"))
                        self._prior[entity] = nxt
                        self._prior.move_to_end(entity)
                        while len(self._prior) > self._cache_cap:
                            self._prior.popitem(last=False)
                done.add("predict")
            except Exception as ex:
                errors.append("predict: %s" % ex)
        if "replay" not in done:
            try:
                q = urllib.parse.urlencode({"incident_id": "incident-pid-%s" % entity, "entity_id": "pid:%s" % entity,
                                            "event_type": tactic.lower().replace(" ", "_"), "description": title, "pillar": rule})
                self.call("POST", "/replay/record?" + q)
                done.add("replay")
            except Exception as ex:
                errors.append("replay: %s" % ex)
        if errors:
            raise RuntimeError("; ".join(errors))
        if aid:
            self._seen[aid] = True
            while len(self._seen) > self._seen_cap:
                self._seen.popitem(last=False)
        self.stats["enriched"] += 1

    def dead_letter(self, raw, reason):
        """Store an alert that could not be enriched. Returns True only when it is on disk (flushed and synced). False means it is NOT
        stored (disk full, no permission, or the file reached its cap): the caller must then not acknowledge the message."""
        self.stats["dead"] += 1
        try:
            size = os.path.getsize(self.dead_path) if os.path.exists(self.dead_path) else 0
            if size >= self.dead_cap:
                self.stats["dead_dropped"] += 1
                log.error("DEAD-LETTER FULL, alert NOT stored (it stays unacknowledged): %s", str(raw)[:200])
                return False
            with open(self.dead_path, "a", encoding="utf-8") as f:
                f.write(json.dumps({"at": time.time(), "reason": str(reason)[:300], "alert": raw}) + "\n")
                f.flush()
                os.fsync(f.fileno())
            return True
        except Exception as ex:
            self.stats["dead_dropped"] += 1
            log.error("dead-letter write failed (%s), alert NOT stored: %s", ex, str(raw)[:200])
            return False


def handle(enricher, breaker, raw, attempts=3, sleep=time.sleep):
    """Handles one message to a final outcome: "ok" (enriched or skipped), "dead" (safely stored in the dead-letter file), or "lost" (it could
    not be enriched AND could not be stored: the caller must not acknowledge the message). Never raises."""
    try:
        alert = json.loads(raw)
        if not isinstance(alert, dict):
            raise ValueError("not an object")
    except Exception as ex:
        stored = enricher.dead_letter(raw.decode("utf-8", "replace") if isinstance(raw, bytes) else raw, "unreadable: %s" % ex)
        return "dead" if stored else "lost"
    done, last = set(), None
    for n in range(attempts):
        while breaker.is_open():
            sleep(1.0)
        try:
            enricher.enrich(alert, done)
            breaker.ok()
            return "ok"
        except Exception as ex:
            last = ex
            breaker.fail()
            enricher.stats["retries"] += 1
            sleep(min(2.0 * (n + 1), 5.0))
    return "dead" if enricher.dead_letter(alert, last) else "lost"


def redrive(enricher, breaker, path, sleep=time.sleep):
    """Re-runs the dead-lettered alerts; the ones that still fail stay in the file. An alert that fails AND cannot be stored again is
    kept in <path>.redriving (which is never overwritten, and is picked up first by the next run), so a redrive can never lose one."""
    work = path + ".redriving"
    lines = []
    if os.path.exists(work):  # left over from an interrupted or partly failed run
        with open(work, encoding="utf-8") as f:
            lines += [l for l in f.read().splitlines() if l.strip()]
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            lines += [l for l in f.read().splitlines() if l.strip()]
        if lines and os.path.exists(work):  # merge into the leftover file first, so nothing is overwritten
            with open(work, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.remove(path)
        elif lines:
            os.replace(path, work)
    if not lines:
        return 0, 0
    before = enricher.stats["dead"]
    kept = []
    for l in lines:
        try:
            alert = json.loads(l)["alert"]
        except Exception:
            if not enricher.dead_letter(l, "unreadable dead-letter line"):
                kept.append(l)
            continue
        out = handle(enricher, breaker, json.dumps(alert).encode() if isinstance(alert, dict) else str(alert).encode(), sleep=sleep)
        if out == "lost":
            kept.append(l)
    if kept:
        with open(work, "w", encoding="utf-8") as f:  # still not stored anywhere else: keep them here
            f.write("\n".join(kept) + "\n")
            f.flush()
            os.fsync(f.fileno())
        log.error("%d alert(s) could not be re-stored; kept in %s", len(kept), work)
    else:
        os.remove(work)
    still = enricher.stats["dead"] - before
    return len(lines) - still, still


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [alert-enricher] %(levelname)s %(message)s")
    secret = os.environ.get("GHOST_INTERNAL_SECRET")
    if not secret:
        log.error("GHOST_INTERNAL_SECRET is not set: the pipeline would reject every call. Refusing to start.")
        sys.exit(2)
    if len(sys.argv) > 1 and sys.argv[1] == "redrive":
        e = Enricher(lambda m, p: _http(m, BASE + p, secret), os.environ.get("GHOST_ENRICH_DEAD", "/data/enrich_dead.jsonl"))
        ok, bad = redrive(e, Breaker(), e.dead_path)
        log.info("redrive finished: %d enriched, %d still failing", ok, bad)
        return
    from confluent_kafka import Consumer
    c = Consumer({**_kafka_sasl(), "bootstrap.servers": os.environ.get("GHOST_BROKERS", "redpanda:9092"),
                  "group.id": os.environ.get("GHOST_ENRICH_GROUP", "ghost-enrich-v1"), "enable.auto.commit": False,
                  "auto.offset.reset": os.environ.get("GHOST_ENRICH_OFFSET_RESET", "latest"), "max.poll.interval.ms": 900000})
    c.subscribe([os.environ.get("GHOST_TOPIC_ALERTS", "ghost.alerts.v1")])
    e = Enricher(lambda m, p: _http(m, BASE + p, secret), os.environ.get("GHOST_ENRICH_DEAD", "/data/enrich_dead.jsonl"))
    b = Breaker()
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    log.info("alert enricher started")
    last = time.monotonic()
    try:
        while not stop:
            liveness.beat()
            m = c.poll(1.0)
            if m is not None and not m.error():
                if handle(e, b, m.value()) == "lost":
                    # Neither enriched nor stored: do NOT commit. Go back to this message and try again after a pause, so a full or
                    # broken disk holds the lane back instead of losing alerts.
                    from confluent_kafka import TopicPartition
                    c.seek(TopicPartition(m.topic(), m.partition(), m.offset()))
                    log.error("alert at %s[%s]@%s not enriched and not stored: holding the lane, will retry", m.topic(), m.partition(), m.offset())
                    time.sleep(5.0)
                    continue
                c.commit(message=m, asynchronous=False)
            if time.monotonic() - last >= 30:
                last = time.monotonic()
                log.info("stats %s", e.stats)
    finally:
        c.close()


if __name__ == "__main__":
    main()
