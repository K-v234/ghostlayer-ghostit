"""Raw-event archive writer (blueprint §05/§06, stage 2).

Consumes the replicated event topics (standard + critical) and persists them the way the old pipeline did, without its
TCP hop: ONE Parquet file per batch under <root>/YYYY/MM/DD/HH/ (same schema/layout as pipeline/server_v2.py), then
event_sink.ship_written (PostgreSQL catalogue + ClickHouse). Offsets are committed only after the Parquet file is on
disk. A failed write keeps the batch in memory and retries it; nothing is committed or forgotten until it is written.
Events are de-duplicated by event_id (the gateway is at-least-once); an id is remembered only after its file was written.
On the first start the offsets are seeded from the old storage lane's committed offsets, so cutover loses and repeats
nothing (see choose_offsets).
"""
import gzip
import json
import logging
import os
import shutil
import liveness
import signal
import sys
import time
from collections import OrderedDict
from datetime import datetime, timezone

from archive_writer import write_parquet, SlotIdAllocator, SLOT_RAW
from seen_journal import SeenJournal, event_key

log = logging.getLogger("raw-archive-writer")
PARTITION_EOF = -191
OFFSET_INVALID = -1001
NATIVE_MAX_BYTES = 64 * 1024            # one stored native payload; a larger one is recorded as truncated, never cut
NATIVE_MIN_FREE = 5 * 1024 ** 3         # the native store stops writing when the disk has less free space than this
PII_MARKERS = ("/etc/passwd", "/etc/shadow", "id_rsa", ".ssh", "credential", "password")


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


def choose_offsets(parts, own, seed):
    """parts: [(topic, partition)]; own/seed: {(topic, partition): offset}. Keep the group's own committed offset;
    otherwise start where the seed group (the old storage lane) stopped; otherwise None (use auto.offset.reset)."""
    out = {}
    for tp in parts:
        o = own.get(tp, OFFSET_INVALID)
        s = seed.get(tp, OFFSET_INVALID)
        out[tp] = o if o is not None and o >= 0 else (s if s is not None and s >= 0 else None)
    return out


def _days(v):
    """A retention in whole days, 1 to 3650; anything else means no retention (nothing is deleted)."""
    try:
        n = int(str(v).strip())
    except (TypeError, ValueError):
        return None
    return n if 1 <= n <= 3650 else None


class RawArchiveWriter:
    def __init__(self, consumer, root, sink, decode, to_event, clock=time.time,
                 max_events=5000, max_age=20.0, poll_batch=2000, seen_cap=200000, journal=None,
                 native_dir=None, native_min_free=NATIVE_MIN_FREE, native_retention_days=None, native_chain=False):
        self.consumer, self.root, self.sink = consumer, root, sink
        self.decode, self.to_event, self.clock = decode, to_event, clock
        self.max_events, self.max_age, self.poll_batch = max_events, max_age, poll_batch
        self._seen = OrderedDict()
        self._seen_cap = seen_cap
        self._journal = SeenJournal(journal, seen_cap) if journal else None
        if self._journal:
            for i in self._journal.load():
                self._seen[i] = True
        self._pending, self._pending_ids = [], {}
        self._first = None
        self._ids = SlotIdAllocator(SLOT_RAW)
        self._files = 0
        self.stats = {"rows": 0, "files": 0, "duplicates": 0, "malformed": 0, "ship_errors": 0, "write_errors": 0}
        # Native payload store (Ghost Event Contract v1, off unless `native_dir` is given). It keeps the agent's own fields next to the
        # archive, in a SEPARATE tree that the Parquet readers never glob (a different file type under a different directory), so it
        # cannot cause a mixed-schema read failure. Best effort: a failure here never blocks or fails the Parquet archive.
        self._native_dir, self._native_min_free = None, native_min_free
        self._native_files = 0
        # Retention (off unless a number of days is given): whole hour directories of the native tree older than that are deleted.
        self._native_keep_s = native_retention_days * 86400 if native_retention_days and native_retention_days > 0 else None
        self._native_pruned_at = None
        self._native_chain_on, self._chain = bool(native_chain), None     # tamper evidence (native_chain.py), off unless asked
        if native_dir:
            if self._inside(native_dir, root):
                log.error("native store disabled: %s is inside the archive root %s", native_dir, root)
            else:
                self._native_dir = native_dir
        self.stats.update({"native_rows": 0, "native_files": 0, "native_errors": 0, "native_skipped_disk": 0, "native_truncated": 0,
                           "native_pruned_files": 0, "native_prune_errors": 0, "native_chain_links": 0, "native_chain_errors": 0,
                           "native_chain_head": ""})

    @staticmethod
    def _inside(path, root):
        a, b = os.path.realpath(path), os.path.realpath(root)
        return a == b or a.startswith(b.rstrip(os.sep) + os.sep)

    @staticmethod
    def _native_record(ev):
        attrs = getattr(ev, "attributes", None)
        try:
            native = {str(k): str(v) for k, v in dict(attrs).items()} if attrs is not None else {}
        except Exception:
            native = {}
        rec = {"tenant_id": str(getattr(ev, "tenant_id", "") or ""), "endpoint_id": str(getattr(ev, "endpoint_id", "") or ""),
               "event_id": str(getattr(ev, "event_id", "") or ""), "event_type": str(getattr(ev, "event_type", "") or ""),
               "boot_id": str(getattr(ev, "boot_id", "") or ""), "monotonic_sequence": int(getattr(ev, "monotonic_sequence", 0) or 0)}
        size = len(json.dumps(native, separators=(",", ":")).encode("utf-8"))
        if size > NATIVE_MAX_BYTES:
            rec["native"], rec["truncated"], rec["native_bytes"] = {}, True, size
        else:
            rec["native"] = native
        return rec

    def _write_native(self, pending, now):
        """Write one gzip JSON-lines file for the batch (temp name, then rename). Never raises."""
        if not self._native_dir or not pending:
            return
        try:
            probe = self._native_dir
            while not os.path.isdir(probe) and os.path.dirname(probe) not in ("", probe):
                probe = os.path.dirname(probe)
            if shutil.disk_usage(probe).free < self._native_min_free:
                self.stats["native_skipped_disk"] += len(pending)
                return
            recs = [self._native_record(ev) for ev in pending]
            self.stats["native_truncated"] += sum(1 for r in recs if r.get("truncated"))
            dt = datetime.fromtimestamp(now, timezone.utc)
            d = os.path.join(self._native_dir, dt.strftime("%Y/%m/%d/%H"))
            os.makedirs(d, exist_ok=True)
            self._native_files += 1
            name = "native_%d_%d_%d.jsonl.gz" % (int(now * 1000), os.getpid(), self._native_files)
            tmp = os.path.join(d, "." + name + ".tmp")
            with gzip.open(tmp, "wt", encoding="utf-8") as fh:
                for r in recs:
                    fh.write(json.dumps(r, separators=(",", ":"), sort_keys=True) + "\n")
            os.replace(tmp, os.path.join(d, name))
            self.stats["native_rows"] += len(recs)
            self.stats["native_files"] += 1
            self._chain_file(os.path.join(d, name))
        except Exception as ex:
            self.stats["native_errors"] += 1
            log.warning("native store skipped: %s", ex)

    def _chain_file(self, path):
        """Add the finished native file to the hash chain (if on). A failure is counted and never blocks the archive."""
        if not self._native_chain_on:
            return
        try:
            if self._chain is None:
                import native_chain          # imported only when the chain is on, so a host without the file (old image) still starts
                self._chain = native_chain.Chain(self._native_dir)
            self.stats["native_chain_head"] = self._chain.append(path)
            self.stats["native_chain_links"] += 1
        except Exception as ex:
            self.stats["native_chain_errors"] += 1
            self._chain = None
            log.warning("native chain skipped: %s", ex)

    def _prune_native(self, now):
        """Delete hour directories (YYYY/MM/DD/HH) of the native tree that ended more than the retention ago. At most once an hour. Only
        files this writer creates (native_*.jsonl.gz and their .tmp) are removed; anything else, and symlinks, are left alone. Never raises."""
        if not self._native_dir or self._native_keep_s is None:
            return
        if self._native_pruned_at is not None and now - self._native_pruned_at < 3600:
            return
        self._native_pruned_at = now
        cutoff = now - self._native_keep_s
        try:
            for y in self._num_dirs(self._native_dir, 4):
                for m in self._num_dirs(y[1], 2):
                    for d in self._num_dirs(m[1], 2):
                        for h in self._num_dirs(d[1], 2):
                            try:
                                end = datetime(int(y[0]), int(m[0]), int(d[0]), int(h[0]), tzinfo=timezone.utc).timestamp() + 3600
                            except ValueError:
                                continue
                            if end > cutoff:
                                continue
                            self._remove_hour(h[1])
                        self._rmdir_if_empty(d[1])
                    self._rmdir_if_empty(m[1])
                self._rmdir_if_empty(y[1])
        except Exception as ex:
            self.stats["native_prune_errors"] += 1
            log.warning("native retention skipped: %s", ex)

    @staticmethod
    def _num_dirs(path, width):
        out = []
        try:
            with os.scandir(path) as it:
                for e in it:
                    if len(e.name) == width and e.name.isdigit() and e.is_dir(follow_symlinks=False):
                        out.append((e.name, e.path))
        except OSError:
            pass
        return sorted(out)

    def _remove_hour(self, path):
        for name in os.listdir(path):
            full = os.path.join(path, name)
            mine = (name.startswith("native_") and name.endswith(".jsonl.gz")) or (name.startswith(".native_") and name.endswith(".tmp"))
            if mine and os.path.isfile(full) and not os.path.islink(full):
                try:
                    os.remove(full)
                    self.stats["native_pruned_files"] += 1
                except OSError:
                    self.stats["native_prune_errors"] += 1
        self._rmdir_if_empty(path)

    @staticmethod
    def _rmdir_if_empty(path):
        try:
            os.rmdir(path)
        except OSError:
            pass

    def _next_id(self, now):
        return self._ids.next(now)

    @staticmethod
    def _agent(ev, e):
        """The build the sender stamped (event attribute `agent_build`), else the collector's own name, else empty.
        Read from the event itself: the real `to_event` (ghost_events.to_pipeline_event) keeps only a fixed key list, which dropped it."""
        attrs = getattr(ev, "attributes", None)
        try:
            b = attrs.get("agent_build", "") if attrs is not None else ""
        except Exception:
            b = ""
        return str(b or e.get("agent_build") or e.get("agent") or "")[:64]

    def _build(self, ev, now):
        e = dict(self.to_event(ev))
        e.pop("_archived", None)
        e["id"] = self._next_id(now)
        e["received_at"] = int(now)
        if e.get("score") is None:
            e["score"] = 10
        e["alert"] = bool(e.get("alert", False))
        e["host"] = e.get("host") or "linux"
        e["agent"] = self._agent(ev, e)
        path = e.get("file") or e.get("path") or ""
        e["dpdp_pii_flag"] = any(p in path for p in PII_MARKERS)
        e["customer_id"] = getattr(ev, "tenant_id", "") or ""
        e["machine_id"] = e.get("machine_id") or ""
        e["event_uuid"] = str(getattr(ev, "event_id", "") or "")
        e["boot_id"] = str(getattr(ev, "boot_id", "") or "")
        e["monotonic_sequence"] = getattr(ev, "monotonic_sequence", 0) or 0
        _p = getattr(ev, "process", None)
        e["proc_start_ns"] = getattr(_p, "start_time_ns", 0) or 0
        e["parent_start_ns"] = getattr(_p, "parent_start_time_ns", 0) or 0
        return e

    def _path(self, now):
        dt = datetime.fromtimestamp(now, timezone.utc)
        self._files += 1
        return os.path.join(self.root, dt.strftime("%Y/%m/%d/%H"),
                            "batch_%d_%d_%d.parquet" % (int(now * 1000), os.getpid(), self._files))

    def _flush(self):
        now = self.clock()
        events = [self._build(ev, now) for ev in self._pending]
        path = self._path(now)
        write_parquet(events, path)                 # durable copy first; failure keeps the batch and does not commit
        self._write_native(self._pending, now)      # optional, best effort, after the archive file exists
        self._prune_native(now)
        if self._journal:
            self._journal.append(list(self._pending_ids))   # durable before the offset commit
        for i in self._pending_ids:
            self._seen[i] = True
        while len(self._seen) > self._seen_cap:
            self._seen.popitem(last=False)
        self._pending, self._pending_ids, self._first = [], {}, None
        try:
            self.sink.ship_written(self.root, path, events)
        except Exception as ex:
            self.stats["ship_errors"] += 1
            log.warning("ClickHouse ship skipped (file stays pending for the shipper loop): %s", ex)
        self.consumer.commit(asynchronous=False)
        self.stats["rows"] += len(events)
        self.stats["files"] += 1
        return len(events)

    def step(self, timeout=0.5):
        """One poll + maybe one flush. Returns rows written. Raises when the Parquet write fails (batch is kept)."""
        msgs = self.consumer.consume(num_messages=self.poll_batch, timeout=timeout)
        consumed = False
        for m in msgs:
            if m.error():
                if m.error().code() != PARTITION_EOF:
                    log.error("consumer error: %s", m.error())
                continue
            consumed = True
            ev = self.decode(m.value())
            if ev is None:
                self.stats["malformed"] += 1
                continue
            eid = event_key(ev)
            if eid in self._seen or eid in self._pending_ids:
                self.stats["duplicates"] += 1
                who = eid.rsplit("/", 1)[0]          # tenant/endpoint: a replay storm shows up per endpoint
                dups = self.stats.setdefault("duplicates_by_endpoint", {})
                if who in dups or len(dups) < 1000:
                    dups[who] = dups.get(who, 0) + 1
                continue
            self._pending_ids[eid] = True   # a dict keeps arrival order: the oldest ids are the ones the bounded window forgets first
            self._pending.append(ev)
            if self._first is None:
                self._first = self.clock()
        if self._pending and (len(self._pending) >= self.max_events or self.clock() - self._first >= self.max_age):
            try:
                return self._flush()
            except Exception:
                self.stats["write_errors"] += 1
                raise
        if consumed and not self._pending:
            self.consumer.commit(asynchronous=False)    # only malformed/duplicate messages were read
        return 0

    def close(self):
        if self._pending:
            try:
                self._flush()
            except Exception as ex:
                log.error("final flush failed (batch will be redelivered): %s", ex)


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [raw-archive-writer] %(levelname)s %(message)s")
    brokers = os.environ.get("GHOST_BROKERS", "redpanda:9092")
    topics = [os.environ.get("GHOST_TOPIC_STANDARD", "ghost.events.v2"),
              os.environ.get("GHOST_TOPIC_CRITICAL", "ghost.events.critical.v2")]
    group = os.environ.get("GHOST_ARCHIVE_RAW_GROUP", "ghost-archive-v1-raw")
    seed_groups = {topics[0]: os.environ.get("GHOST_SEED_GROUP_STANDARD", "ghost-store-v1-standard"),
                   topics[1]: os.environ.get("GHOST_SEED_GROUP_CRITICAL", "ghost-store-v1-critical")}
    root = os.environ.get("GHOST_ARCHIVE_ROOT", "/data/parquet")
    os.environ.setdefault("GHOST_CH_TIMEOUT", "10")
    sys.path.insert(0, "/app/db")
    import event_sink
    from confluent_kafka import Consumer, TopicPartition
    from ghost_events import decode, to_pipeline_event, Deduper  # noqa: F401  (Deduper kept for parity)

    def on_assign(c, parts):
        tps = [(p.topic, p.partition) for p in parts]
        own = {(t.topic, t.partition): t.offset for t in c.committed(parts, timeout=10)}
        seed = {}
        for topic, sg in seed_groups.items():
            ps = [TopicPartition(t, p) for (t, p) in tps if t == topic]
            if not ps:
                continue
            probe = Consumer({**_kafka_sasl(), "bootstrap.servers": brokers, "group.id": sg, "enable.auto.commit": False})
            try:
                for t in probe.committed(ps, timeout=10):
                    seed[(t.topic, t.partition)] = t.offset
            finally:
                probe.close()
        chosen = choose_offsets(tps, own, seed)
        for p in parts:
            o = chosen[(p.topic, p.partition)]
            if o is not None:
                p.offset = o
        log.info("assigned %s; starting offsets %s", [(p.topic, p.partition) for p in parts],
                 {"%s/%d" % k: v for k, v in chosen.items()})
        c.assign(parts)

    c = Consumer({**_kafka_sasl(), "bootstrap.servers": brokers, "group.id": group, "enable.auto.commit": False,
                  "auto.offset.reset": os.environ.get("GHOST_ARCHIVE_OFFSET_RESET", "latest"),
                  "max.poll.interval.ms": 900000})
    c.subscribe(topics, on_assign=on_assign)
    w = RawArchiveWriter(c, root, event_sink, decode, to_pipeline_event,
                         max_events=int(os.environ.get("GHOST_ARCHIVE_MAX_EVENTS", "5000")),
                         max_age=float(os.environ.get("GHOST_ARCHIVE_MAX_AGE", "20")),
                         # how many recent events are remembered for de-duplication (and kept in the journal): it must be larger than
                         # the events one endpoint can replay, i.e. its peak rate times the replay window
                         seen_cap=int(os.environ.get("GHOST_ARCHIVE_SEEN_CAP", "200000")),
                         journal=os.environ.get("GHOST_ARCHIVE_SEEN_FILE") or os.path.join(root, ".seen_events"),
                         # unset = off. A directory OUTSIDE the archive root (for example /data/native); needs free disk (see NATIVE_MIN_FREE)
                         native_dir=os.environ.get("GHOST_NATIVE_STORE_DIR") or None,
                         native_min_free=int(os.environ.get("GHOST_NATIVE_MIN_FREE_BYTES", str(NATIVE_MIN_FREE))),
                         # unset or not a whole number of days from 1 to 3650 = keep everything (no deletion)
                         native_retention_days=_days(os.environ.get("GHOST_NATIVE_RETENTION_DAYS")),
                         # 1 = hash-chain every finished native file (tamper evidence); anything else = off
                         native_chain=os.environ.get("GHOST_NATIVE_CHAIN") == "1")
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    log.info("raw archive writer started: topics=%s group=%s root=%s", topics, group, root)
    last = time.monotonic()
    try:
        while not stop:
            liveness.beat()
            try:
                w.step()
            except Exception as ex:
                log.error("batch failed, will be retried: %s", ex)
                time.sleep(2)
            if time.monotonic() - last >= 30:
                last = time.monotonic()
                log.info("stats %s", w.stats)
    finally:
        w.close()
        c.close()
        log.info("raw archive writer stopped: %s", w.stats)


if __name__ == "__main__":
    main()
