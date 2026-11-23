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


def _counts_sql():
    quoted = ",".join("'%s'" % t for t in TYPES)                  # TYPES is a constant tuple of identifiers, not user input
    per_type = ", ".join("countIf(type = '%s')" % t for t in TYPES)
    return ("SELECT intDiv(received_at, {w:UInt32}) AS win, count() AS n, %s, countIf(type NOT IN (%s)) AS other, "
            "uniqExact(comm), uniqExact(pid), uniqExact(dport), uniqExact(daddr), avg(uid = 0), avg(score) "
            "FROM ghost_events WHERE kind = 'raw' AND customer_id = {t:String} "
            "GROUP BY win HAVING n >= {m:UInt32} ORDER BY win FORMAT TabSeparated" % (per_type, quoted))


FLAGGED_SQL = ("SELECT DISTINCT intDiv(received_at, {w:UInt32}) FROM ghost_events "
               "WHERE customer_id = {t:String} AND (alert OR kind != 'raw') FORMAT TabSeparated")


def transform(row):
    """TSV row -> (window id, feature vector). Counts and distinct counts are log-scaled so a flood does not dwarf the rest."""
    vals = [float(x) for x in row]
    win, n = int(vals[0]), vals[1]
    counts = vals[1:2 + len(TYPES) + 1 + 4]                       # n_events, per type, other, 4 distincts
    frac_uid0, mean_score = vals[-2], vals[-1]
    v = [math.log1p(c) for c in counts] + [frac_uid0, mean_score / 100.0]
    return win, np.asarray(v, dtype=np.float64)


def windows(ch, tenant, window_s=2, min_events=50):
    """(window ids, X (n, DIM), flagged bool array) for a tenant. flagged = the window contains a detection or alert."""
    rows = ch.tsv(_counts_sql(), w=window_s, t=tenant, m=min_events)
    flagged = {int(r[0]) for r in ch.tsv(FLAGGED_SQL, w=window_s, t=tenant)}
    ids, vecs = [], []
    for r in rows:
        w, v = transform(r)
        if len(v) != DIM or not np.all(np.isfinite(v)):
            continue
        ids.append(w)
        vecs.append(v)
    X = np.vstack(vecs) if vecs else np.zeros((0, DIM))
    return np.asarray(ids), X, np.asarray([i in flagged for i in ids], dtype=bool)
