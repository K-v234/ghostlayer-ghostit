"""Read-only metrics exporter for Ghost IT service state (Prometheus text format; standard library + psycopg).
Reads PostgreSQL and ClickHouse with read-only accounts and never writes. Every query is time-bounded and cached; each query reports
its own ok flag (ghostit_exporter_query_ok) so a failing or mis-specified query is visible instead of silent."""
import os
import re
import time
import threading
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psycopg

E = os.environ.get
PGKW = dict(host=E("MET_PG_HOST", "postgres"), dbname=E("MET_PG_DB", "ghostit"), user=E("MET_PG_USER", "ghostit_metrics"),
            password=E("MET_PG_PASSWORD", ""), connect_timeout=3, autocommit=True,
            options="-c default_transaction_read_only=on -c statement_timeout=3000")
CH_URL, CH_USER, CH_PW, CH_DB = E("MET_CH_URL", "http://clickhouse:8123"), E("MET_CH_USER", "ghostit_metrics"), E("MET_CH_PASSWORD", ""), E("MET_CH_DB", "ghostit")
PG_TTL, CH_TTL = float(E("MET_PG_TTL", "10")), float(E("MET_CH_TTL", "30"))
TEXTFILE_DIR = E("MET_TEXTFILE_DIR", "")      # *.prom files dropped here by host jobs (certificate checks) are appended to /metrics
_LABELS = r'="[^"\\\n]*"'
_SAMPLE = re.compile(r'[a-zA-Z_:][a-zA-Z0-9_:]*(\{([a-zA-Z_][a-zA-Z0-9_]*' + _LABELS + r'(,[a-zA-Z_][a-zA-Z0-9_]*' + _LABELS + r')*)?\})? -?[0-9]+(\.[0-9]+)?([eE][-+]?[0-9]+)?')
_META = re.compile(r"# (HELP|TYPE) [a-zA-Z_:][a-zA-Z0-9_:]* [^\n]{0,200}")

PG_Q = [
    ("ghostit_gcrf_recoveries_24h", "GCRF recoveries started in the last 24 h, by state", ["state"],
     "select state, count(*) from gcrf_recoveries where started_at > now() - interval '24 hours' group by state"),
    ("ghostit_gcrf_last_recovery_age_seconds", "Seconds since the last GCRF recovery started (-1 = none)", [],
     "select coalesce(extract(epoch from now() - max(started_at)), -1) from gcrf_recoveries"),
    ("ghostit_gcrf_time_to_recovery_seconds_avg_24h", "Average GCRF time to recovery over 24 h", [],
     "select coalesce(avg(time_to_recovery_s), 0) from gcrf_recoveries where started_at > now() - interval '24 hours' and time_to_recovery_s is not null"),
    ("ghostit_commands_24h", "Signed commands created in the last 24 h, by status", ["status"],
     "select status, count(*) from commands where created_at > now() - interval '24 hours' group by status"),
    ("ghostit_commands_oldest_open_age_seconds", "Age of the oldest unexpired, uncompleted command", [],
     "select coalesce(extract(epoch from now() - min(created_at)), 0) from commands where completed_at is null and expires_at > now()"),
    ("ghostit_approvals_pending", "Pending two-person approvals", [],
     "select count(*) from approvals where status = 'pending' and expires_at > now()"),
    ("ghostit_approvals_oldest_pending_age_seconds", "Age of the oldest pending approval", [],
     "select coalesce(extract(epoch from now() - min(requested_at)), 0) from approvals where status = 'pending' and expires_at > now()"),
    ("ghostit_fl_rounds_24h", "Federated rounds opened in the last 24 h, by state", ["state"],
     "select state, count(*) from fl_rounds where opened_at > now() - interval '24 hours' group by state"),
    ("ghostit_endpoints", "Registered endpoints by status", ["status"], "select status, count(*) from endpoints group by status"),
    ("ghostit_endpoint_newest_seen_age_seconds", "Seconds since any endpoint was last seen (-1 = none)", [],
     "select coalesce(extract(epoch from now() - max(last_seen)), -1) from endpoints"),
    ("ghostit_incidents_open", "Open incidents", [], "select count(*) from incidents where closed is not true"),
]
CH_Q = [
    ("ghostit_ch_events_last_10m", "Events stored in ClickHouse in the last 10 minutes", [],
     "select count() from ghost_events where received_dt > now() - INTERVAL 10 MINUTE"),
    ("ghostit_ch_machine_newest_event_age_seconds", "Seconds since the newest stored event per machine (machines silent for 10 min are absent)", ["machine"],
     "select machine_id, toUInt32(now() - max(received_dt)) from ghost_events where received_dt > now() - INTERVAL 10 MINUTE group by machine_id"),
    ("ghostit_canary_hits_1h", "Canary hit events stored in the last hour", [],
     "select count() from ghost_events where received_dt > now() - INTERVAL 1 HOUR and type = 'canary_hit'"),
]
_cache, _lock = {}, threading.Lock()


def esc(v):
    return str(v).replace("\\", "\\\\").replace('"', '\\"').replace("\n", " ")


def ch(sql):
    qs = urllib.parse.urlencode({"readonly": "2", "database": CH_DB, "default_format": "TSV", "max_memory_usage": "300000000", "max_execution_time": "5", "query": sql})
    req = urllib.request.Request(CH_URL + "/?" + qs, headers={"X-ClickHouse-User": CH_USER, "X-ClickHouse-Key": CH_PW})
    body = urllib.request.urlopen(req, timeout=8).read().decode()
    return [l.split("\t") for l in body.splitlines() if l]


def cached(key, ttl, fn):
    now = time.time()
    with _lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < ttl:
            return hit[1]
    try:
        val = ("ok", fn())
    except Exception as e:
        val = ("err", str(e)[:120])
    with _lock:
        _cache[key] = (now, val)
    return val


def emit(out, ok, name, help_, labels, res):
    out.append("# HELP %s %s" % (name, help_)); out.append("# TYPE %s gauge" % name)
    ok.append((name, 1 if res[0] == "ok" else 0))
    if res[0] != "ok":
        return
    for row in res[1]:
        *lv, val = row
        try:
            v = float(val)
        except (TypeError, ValueError):
            continue
        lab = ",".join('%s="%s"' % (k, esc(x)) for k, x in zip(labels, lv))
        out.append("%s%s %s" % (name, "{%s}" % lab if lab else "", v))


def textfiles(out):
    """Appends the samples of the *.prom files in TEXTFILE_DIR; a line that does not look like a sample or a HELP/TYPE line is dropped."""
    if not TEXTFILE_DIR:
        return
    try:
        names = sorted(n for n in os.listdir(TEXTFILE_DIR) if n.endswith(".prom"))
    except OSError:
        return
    if names:
        out.append("# HELP ghostit_exporter_textfile_age_seconds Age of each metrics file read from the text file directory"); out.append("# TYPE ghostit_exporter_textfile_age_seconds gauge")
    for n in names:
        p = os.path.join(TEXTFILE_DIR, n)
        try:
            with open(p, "rb") as fh:
                data = fh.read(65536).decode("utf-8", "replace")
            age = time.time() - os.stat(p).st_mtime
        except OSError:
            continue
        for line in data.splitlines():
            if _META.fullmatch(line) or _SAMPLE.fullmatch(line):
                out.append(line)
        out.append('ghostit_exporter_textfile_age_seconds{file="%s"} %.0f' % (esc(n), age))


def collect():
    t0, out, ok, conn, perr = time.time(), [], [], None, ""
    try:
        conn = psycopg.connect(**PGKW)
    except Exception as e:
        perr = str(e)[:120]
    for name, help_, labels, sql in PG_Q:
        def f(sql=sql):
            if conn is None:
                raise RuntimeError(perr)
            with conn.cursor() as c:
                c.execute(sql)
                return [list(r) for r in c.fetchall()]
        emit(out, ok, name, help_, labels, cached("pg:" + name, PG_TTL, f))
    if conn is not None:
        conn.close()
    for name, help_, labels, sql in CH_Q:
        emit(out, ok, name, help_, labels, cached("ch:" + name, CH_TTL, lambda sql=sql: ch(sql)))
    out.append("# HELP ghostit_exporter_query_ok 1 if the query behind a metric succeeded"); out.append("# TYPE ghostit_exporter_query_ok gauge")
    out += ['ghostit_exporter_query_ok{query="%s"} %d' % (n, v) for n, v in ok]
    textfiles(out)
    out.append("# TYPE ghostit_exporter_scrape_seconds gauge"); out.append("ghostit_exporter_scrape_seconds %.3f" % (time.time() - t0))
    return "\n".join(out) + "\n"


class H(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/metrics":
            body, code = collect().encode(), 200
        elif self.path == "/health":
            body, code = b"ok\n", 200
        else:
            body, code = b"not found\n", 404
        self.send_response(code); self.send_header("Content-Type", "text/plain; version=0.0.4"); self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", 9110), H).serve_forever()
