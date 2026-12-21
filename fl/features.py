"""Behavioural feature vectors from real telemetry (ClickHouse ghost_events), one vector per time window.
FEATURES_V1 is a fixed, versioned schema: every participant must produce the same vector from its own data.
Reads only; queries use server-side parameters (no string-built SQL)."""
import math
import os
import urllib.parse
import urllib.request

import numpy as np

TYPES = ("read", "recvfrom", "sendto", "lsm_open", "recvmsg", "sendmsg", "write", "clone", "open", "udp_recv", "udp_send",
         "cap_check", "socket", "connect", "tcp_close")
FEATURES_V1 = ["n_events"] + ["n_" + t for t in TYPES] + ["n_other", "distinct_comm", "distinct_pid", "distinct_dport",
                                                           "distinct_daddr", "frac_uid0", "mean_score"]
DIM = len(FEATURES_V1)


class SourceError(Exception):
    pass


class ClickHouse:
    def __init__(self, url=None, user=None, password=None, database=None, timeout=60):
        self.url = url or "http://%s:8123/" % os.environ.get("GHOST_CH_HOST", "clickhouse")
        self.user = user or os.environ.get("GHOST_CH_USER", "ghostit")
        self.password = password if password is not None else os.environ.get("GHOST_CH_PASSWORD", "")
        self.database = database or os.environ.get("GHOST_CH_DATABASE", "ghostit")
        self.timeout = timeout

    def tsv(self, sql, **params):
        q = urllib.parse.urlencode({"param_" + k: v for k, v in params.items()})
        req = urllib.request.Request(self.url + "?" + q, data=sql.encode(), method="POST", headers={
            "X-ClickHouse-User": self.user, "X-ClickHouse-Key": self.password, "X-ClickHouse-Database": self.database})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                body = r.read().decode()
        except Exception as e:
            raise SourceError(str(e))
        return [line.split("\t") for line in body.splitlines() if line]


RECV = "intDiv(received_at, {w:UInt32})"                              # ingest time: lags the event by the pipeline backlog
EVENT = "intDiv(toUInt64(ts / 1000000000) + {b:UInt64}, {w:UInt32})"  # event time: ts is monotonic ns since boot, + boot epoch


def _counts_sql(win=RECV, boot=False):
    quoted = ",".join("'%s'" % t for t in TYPES)                  # TYPES is a constant tuple of identifiers, not user input
    per_type = ", ".join("countIf(type = '%s')" % t for t in TYPES)
    return ("SELECT %s AS win, count() AS n, %s, countIf(type NOT IN (%s)) AS other, "
            "uniqExact(comm), uniqExact(pid), uniqExact(dport), uniqExact(daddr), avg(uid = 0), avg(score) "
            "FROM ghost_events WHERE kind = 'raw' AND customer_id = {t:String} %s"
            "GROUP BY win HAVING n >= {m:UInt32} ORDER BY win FORMAT TabSeparated"
            % (win, per_type, quoted, "AND received_at >= {s:UInt64} " if boot else ""))


def _flagged_sql(win=RECV, boot=False):
    return ("SELECT DISTINCT %s FROM ghost_events WHERE customer_id = {t:String} AND (alert OR kind != 'raw') %sFORMAT TabSeparated"
            % (win, "AND received_at >= {s:UInt64} " if boot else ""))


FLAGGED_SQL = _flagged_sql()


def transform(row):
    """TSV row -> (window id, feature vector). Counts and distinct counts are log-scaled so a flood does not dwarf the rest."""
    vals = [float(x) for x in row]
    win, n = int(vals[0]), vals[1]
    counts = vals[1:2 + len(TYPES) + 1 + 4]                       # n_events, per type, other, 4 distincts
    frac_uid0, mean_score = vals[-2], vals[-1]
    v = [math.log1p(c) for c in counts] + [frac_uid0, mean_score / 100.0]
    return win, np.asarray(v, dtype=np.float64)


WINDOW_S = 2   # seconds per feature window; the reference builder must use the same value


def windows(ch, tenant, window_s=WINDOW_S, min_events=50, boot_epoch=None, since=None):
    """(window ids, X (n, DIM), flagged bool array) for a tenant. flagged = the window contains a detection or alert.
    boot_epoch=None windows by ingest time. With boot_epoch (unix time of the machine's boot) windows are by EVENT time and only
    rows ingested since `since` (default: that boot) are used: the agent's ts clock is boot-relative, and ingest lags events by minutes under load."""
    if boot_epoch is None:
        rows = ch.tsv(_counts_sql(), w=window_s, t=tenant, m=min_events)
        flagged = {int(r[0]) for r in ch.tsv(FLAGGED_SQL, w=window_s, t=tenant)}
    else:
        rows = ch.tsv(_counts_sql(EVENT, True), w=window_s, t=tenant, m=min_events, b=int(boot_epoch), s=int(since if since is not None else boot_epoch))
        flagged = {int(r[0]) for r in ch.tsv(_flagged_sql(EVENT, True), w=window_s, t=tenant, b=int(boot_epoch), s=int(since if since is not None else boot_epoch))}
    ids, vecs = [], []
    for r in rows:
        w, v = transform(r)
        if len(v) != DIM or not np.all(np.isfinite(v)):
            continue
        ids.append(w)
        vecs.append(v)
    X = np.vstack(vecs) if vecs else np.zeros((0, DIM))
    return np.asarray(ids), X, np.asarray([i in flagged for i in ids], dtype=bool)


def load_labels(path):
    """JSON written by redteam.sh: [{"name":..., "start":epoch_s, "end":epoch_s}, ...]"""
    import json
    with open(path) as f:
        rows = json.load(f)
    return [(str(r["name"]), int(r["start"]), int(r["end"])) for r in rows]


def label_windows(ids, ranges, window_s=2, margin=(1, 3)):
    """Window w covers [w*window_s, (w+1)*window_s). It belongs to an attack phase if it overlaps [start-m0, end+m1] (the
    margin absorbs agent -> pipeline delay). Returns (flagged bool array, phase name array, '' for benign)."""
    ph = np.array([""] * len(ids), dtype=object)
    for name, a, b in ranges:
        lo, hi = a - margin[0], b + margin[1]
        for i, w in enumerate(ids):
            if w * window_s < hi and (w + 1) * window_s > lo:
                ph[i] = name
    return ph != "", ph
