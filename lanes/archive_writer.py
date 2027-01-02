"""Archive writer (blueprint §05/§06): persists the alerts topic the way the old pipeline did, without its TCP hop.

For every batch of alerts from ghost.alerts.v1 it writes ONE Parquet file under <root>/alerts/YYYY/MM/DD/HH/ (same schema
and layout as pipeline/server_v2.py), then hands the file to event_sink.ship_written (PostgreSQL catalogue + ClickHouse).
Offsets are committed only after the Parquet file is durably on disk. ClickHouse shipping is best effort: a file left
pending is picked up by the shipper loop that already runs in the pipeline. Alerts are de-duplicated by alert_id
(at-least-once delivery); an id is remembered only after its file was written.
"""
import json
import logging
import os
import liveness
import signal
import sys
import time
from collections import OrderedDict
from datetime import datetime, timezone

try:
    from seen_journal import SeenJournal
except ImportError:                      # imported as a package module
    from lanes.seen_journal import SeenJournal

import pyarrow as pa
import pyarrow.parquet as pq

log = logging.getLogger("archive-writer")
PARTITION_EOF = -191

SCHEMA = pa.schema([
    pa.field("id", pa.int64()), pa.field("ts", pa.int64()), pa.field("received_at", pa.int64()),
    pa.field("pid", pa.int32()), pa.field("ppid", pa.int32()), pa.field("uid", pa.int32()), pa.field("gid", pa.int32()),
    pa.field("comm", pa.string()), pa.field("type", pa.string()), pa.field("score", pa.int16()),
    pa.field("alert", pa.bool_()), pa.field("reasons", pa.string()), pa.field("file", pa.string()),
    pa.field("args", pa.string()), pa.field("flags", pa.int32()), pa.field("daddr", pa.string()),
    pa.field("dport", pa.int32()), pa.field("family", pa.int32()), pa.field("clone_flags", pa.int64()),
    pa.field("dpdp_pii_flag", pa.bool_()), pa.field("integrity", pa.int32()),
    pa.field("customer_id", pa.string()), pa.field("machine_id", pa.string()),
    pa.field("event_uuid", pa.string()), pa.field("boot_id", pa.string()), pa.field("monotonic_sequence", pa.int64()),
    pa.field("proc_start_ns", pa.int64()), pa.field("parent_start_ns", pa.int64()),
    pa.field("coalesced", pa.int32()),
    # NO `agent` column on purpose: DuckDB reads the whole archive through one glob and fails with a schema mismatch when files with and
    # without a column are read together (pipeline/server_v2.py parquet_events view). The agent build reaches ClickHouse through
    # db/event_sink.py extras instead.
])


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


def _i(v):
    """int(v or 0) that never raises: one bad field must not lose a whole batch."""
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def write_parquet(events, path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    rows = {f.name: [] for f in SCHEMA}
    for e in events:
        rows["id"].append(_i(e.get("id")))
        rows["ts"].append(_i(e.get("ts")))
        rows["received_at"].append(_i(e.get("received_at")))
        for k in ("pid", "ppid", "uid", "gid"):
            rows[k].append(_i(e.get(k)))
        rows["comm"].append(str(e.get("comm", "")))
        rows["type"].append(str(e.get("type") or e.get("event_type") or ""))
        rows["score"].append(_i(e.get("score")))
        rows["alert"].append(bool(e.get("alert", False)))
        rows["reasons"].append(json.dumps(e.get("reasons", [])))
        rows["file"].append(e.get("file") or e.get("path"))
        rows["args"].append(e.get("args"))
        rows["flags"].append(_i(e.get("flags")))
        rows["daddr"].append(e.get("daddr"))
        rows["dport"].append(_i(e.get("dport")))
        rows["family"].append(_i(e.get("family")))
        rows["clone_flags"].append(_i(e.get("clone_flags")))
        rows["dpdp_pii_flag"].append(bool(e.get("dpdp_pii_flag", False)))
        rows["integrity"].append(_i(e.get("integrity")))
        rows["customer_id"].append(str(e.get("customer_id") or ""))
        rows["machine_id"].append(str(e.get("machine_id") or ""))
        rows["event_uuid"].append(str(e.get("event_uuid") or ""))
        rows["boot_id"].append(str(e.get("boot_id") or ""))
        rows["monotonic_sequence"].append(_i(e.get("monotonic_sequence")))
        rows["proc_start_ns"].append(_i(e.get("proc_start_ns")))
        rows["parent_start_ns"].append(_i(e.get("parent_start_ns")))
        _c = _i(e.get("coalesced"))
        rows["coalesced"].append(min(max(_c, 1), 1_000_000))   # occurrences this record stands for (1 = a plain event)
    table = pa.table(rows, schema=SCHEMA)
    tmp = path + ".tmp"
    pq.write_table(table, tmp, compression="snappy", row_group_size=10_000)
    # The file must be on disk BEFORE the rename makes it visible, and the rename itself must be on disk before the batch is acknowledged:
    # otherwise a power loss can leave a visible but empty or truncated parquet file for events that were already committed.
    fd = os.open(tmp, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)
    try:
        dfd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass  # directories cannot be opened for fsync on every platform


SLOT_PIPELINE, SLOT_RAW, SLOT_ALERT = 0, 1, 2   # one slot per process that issues ids into ghost_events; 3 is spare


class SlotIdAllocator:
    """Event ids that two processes can never issue twice.

    Layout (same magnitude and time order as the earlier ``now_ms << 10``): ``(ms << 10) | (slot << 8) | seq`` with a 2-bit slot
    and an 8-bit sequence, so one process may issue 256 ids per millisecond. The pipeline, the raw archive writer and the alert
    archive writer all write into one table; they used to share one formula, so any two of them issuing in the same millisecond
    produced identical ids. Per process the ids strictly increase, even if the clock steps back; when a millisecond is used up the
    allocator borrows the next one. ``seed(last_id)`` makes the next id larger than anything already stored (restart safety)."""

    SEQ_MAX = 255

    def __init__(self, slot):
        if not 0 <= slot <= 3:
            raise ValueError("slot must be 0..3")
        self.slot = slot
        self._ms = 0
        self._seq = self.SEQ_MAX

    def seed(self, last_id):
        ms = int(last_id) >> 10
        if ms >= self._ms:
            self._ms, self._seq = ms, self.SEQ_MAX   # the next call moves on to ms + 1

    def next(self, now):
        ms = int(now * 1000)
        if ms <= self._ms:                 # same millisecond, or the clock went backwards: stay on our own timeline
            ms = self._ms
            if self._seq >= self.SEQ_MAX:
                ms, self._seq = ms + 1, -1
        else:
            self._seq = -1
        self._ms = ms
        self._seq += 1
        return (ms << 10) | (self.slot << 8) | self._seq



class ArchiveWriter:
    def __init__(self, consumer, root, sink, fallback_tenant="", clock=time.time, max_batch=2000, seen_cap=50000, max_age=0.0, journal=None):
        self.consumer, self.root, self.sink = consumer, root, sink
        self.fallback_tenant, self.clock, self.max_batch = fallback_tenant, clock, max_batch
        self._seen = OrderedDict()
        self._seen_cap = seen_cap
        self._journal = SeenJournal(journal, seen_cap) if journal else None
        if self._journal:
            for i in self._journal.load():
                self._seen[i] = True
        self.max_age = float(max_age)          # 0 = write every batch at once; > 0 = hold alerts up to this many seconds per file
        self._pending, self._pending_ids, self._first = [], set(), None
        self._ids = SlotIdAllocator(SLOT_ALERT)
        self._files = 0
        self.stats = {"rows": 0, "files": 0, "duplicates": 0, "malformed": 0, "ship_errors": 0}

    def _next_id(self, now):
        return self._ids.next(now)

    def _event(self, a, now):
        e = dict(a)
        e.pop("alert_id", None)
        e["id"] = self._next_id(now)
        e["received_at"] = int(now)
        e["type"] = a.get("type") or a.get("event_type") or "detection"
        e["host"] = a.get("host") or "linux"
        e["agent"] = a.get("agent") or ""
        e["customer_id"] = a.get("customer_id") or self.fallback_tenant
        e["machine_id"] = a.get("machine_id") or ""
        return e

    def _path(self, now):
        dt = datetime.fromtimestamp(now, timezone.utc)
        self._files += 1
        return os.path.join(self.root, "alerts", dt.strftime("%Y/%m/%d/%H"),
                            "batch_%d_%d_%d.parquet" % (int(now * 1000), os.getpid(), self._files))

    def step(self, timeout=0.5, force=False):
        """Process one batch. Returns rows written. Raises (without committing) if the Parquet file cannot be written."""
        msgs = self.consumer.consume(num_messages=self.max_batch, timeout=timeout)
        alerts, ids, got = [], set(), False
        for m in msgs:
            if m.error():
                if m.error().code() != PARTITION_EOF:
                    log.error("consumer error: %s", m.error())
                continue
            got = True
            try:
                a = json.loads(m.value())
            except (ValueError, TypeError):
                a = None
            if not isinstance(a, dict):
                self.stats["malformed"] += 1
                continue
            aid = a.get("alert_id")
            if aid and (aid in self._seen or aid in ids or aid in self._pending_ids):
                self.stats["duplicates"] += 1
                continue
            if aid:
                ids.add(aid)
            alerts.append(a)
        if alerts:
            if not self._pending:
                self._first = self.clock()
            self._pending.extend(alerts)
            self._pending_ids |= ids
        if not self._pending:
            if got:
                self.consumer.commit(asynchronous=False)
            return 0
        now = self.clock()
        if (not force and self.max_age > 0 and len(self._pending) < self.max_batch
                and now - self._first < self.max_age):
            return 0                                    # keep holding; offsets are committed only after the file is written
        alerts, ids = self._pending, self._pending_ids
        events = [self._event(a, now) for a in alerts]
        path = self._path(now)
        write_parquet(events, path)                     # durable copy first; failure -> no commit -> redelivery
        if self._journal:
            self._journal.append(sorted(ids))           # durable before the offset commit
        self._pending, self._pending_ids, self._first = [], set(), None
        for aid in ids:
            self._seen[aid] = True
        while len(self._seen) > self._seen_cap:
            self._seen.popitem(last=False)
        try:
            self.sink.ship_written(self.root, path, events)
        except Exception as ex:
            self.stats["ship_errors"] += 1
            log.warning("ClickHouse ship skipped (file stays pending for the shipper loop): %s", ex)
        self.consumer.commit(asynchronous=False)
        self.stats["rows"] += len(events)
        self.stats["files"] += 1
        return len(events)


def retention_settings(env=None):
    """(raw_days, alert_days, every_s) from the environment, defaults as in the old pipeline thread (90, 365, hourly).
    None when a value is not a sane number: refuse, never guess (0 days would delete the whole archive)."""
    e = os.environ if env is None else env
    try:
        raw = int(e.get("GHOST_RETENTION_RAW_DAYS", "90"))
        alert = int(e.get("GHOST_RETENTION_ALERT_DAYS", "365"))
        every = int(e.get("GHOST_RETENTION_EVERY_S", "3600"))
    except ValueError:
        return None
    if raw < 7 or alert < 7 or every < 60:
        return None
    return raw, alert, every


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [archive-writer] %(levelname)s %(message)s")
    brokers = os.environ.get("GHOST_BROKERS", "redpanda:9092")
    topic = os.environ.get("GHOST_TOPIC_ALERTS", "ghost.alerts.v1")
    group = os.environ.get("GHOST_ARCHIVE_GROUP", "ghost-archive-v1-alerts")
    root = os.environ.get("GHOST_ARCHIVE_ROOT", "/data/parquet")
    fallback = os.environ.get("GHOST_ALERT_FALLBACK_TENANT", "customer-test-001")
    os.environ.setdefault("GHOST_CH_TIMEOUT", "10")
    sys.path.insert(0, "/app/db")
    import event_sink
    from confluent_kafka import Consumer
    c = Consumer({**_kafka_sasl(), "bootstrap.servers": brokers, "group.id": group, "enable.auto.commit": False,
                  "auto.offset.reset": os.environ.get("GHOST_ARCHIVE_OFFSET_RESET", "latest"),
                  "max.poll.interval.ms": 900000})
    c.subscribe([topic], on_assign=lambda _c, parts: log.info("assigned partitions %s", [p.partition for p in parts]))
    w = ArchiveWriter(c, root, event_sink, fallback, max_age=float(os.environ.get("GHOST_ARCHIVE_ALERT_MAX_AGE", "10")),
                      journal=os.environ.get("GHOST_ARCHIVE_SEEN_FILE") or os.path.join(root, ".seen_alerts"))
    stop = []
    signal.signal(signal.SIGTERM, lambda *_: stop.append(1))
    signal.signal(signal.SIGINT, lambda *_: stop.append(1))
    log.info("archive writer started: topic=%s group=%s root=%s", topic, group, root)
    rs = retention_settings()
    if rs is None:
        log.error("retention NOT running: GHOST_RETENTION_* must be numbers (raw and alert days >= 7, interval >= 60 s)")
    else:
        raw_d, alert_d, every = rs
        import threading as _th

        def _retention_loop():
            time.sleep(60)
            while not stop:
                n = event_sink.retention(root, raw_days=raw_d, alert_days=alert_d)
                if n is None:
                    log.warning("retention: catalogue unavailable, will retry")
                elif n:
                    log.info("retention: deleted %d files (raw > %d d, alerts > %d d)", n, raw_d, alert_d)
                for _ in range(every):
                    if stop:
                        break
                    time.sleep(1)
        _th.Thread(target=_retention_loop, daemon=True).start()
        log.info("retention on: raw %d d, alerts %d d, every %d s", raw_d, alert_d, every)
    last = time.monotonic()
    try:
        while not stop:
            liveness.beat()
            try:
                w.step()
            except Exception as ex:
                log.error("batch failed, will be redelivered: %s", ex)
                time.sleep(2)
            if time.monotonic() - last >= 30:
                last = time.monotonic()
                log.info("stats %s", w.stats)
    finally:
        try:
            w.step(timeout=0, force=True)
        except Exception as ex:
            log.error("final flush failed (alerts stay uncommitted and are redelivered): %s", ex)
        c.close()
        log.info("archive writer stopped: %s", w.stats)


if __name__ == "__main__":
    main()
