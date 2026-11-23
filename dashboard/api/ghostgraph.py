"""Evidence graph for Investigation Studio (blueprint 04). Built from observed telemetry only: every edge names the event it came from,
so an analyst can jump from an edge to its source. Nothing here is inferred; the 'observed' flag is carried for the day inferred links exist.
ClickHouse access goes through a tiny interface (rows(sql, params) -> list[dict]) so tests run the real SQL on an embedded engine."""
import json
import urllib.parse
import urllib.request
from collections import Counter, defaultdict

MAX_DEPTH_UP, MAX_DEPTH_DOWN = 8, 3
PER_PROCESS_LEAVES = 6
MAX_LINEAGE_PIDS = 300
FILE_TYPES = {"open", "openat", "read", "write", "unlink", "rename", "chmod", "creat", "file_open", "file_read", "file_write", "file_create", "file_modify", "file_close_write"}
SKIP_ADDR = {"", "0.0.0.0", "::"}


class HttpClickHouse:
    """Read-only ClickHouse HTTP client (parameters travel as param_*, never interpolated into SQL)."""
    def __init__(self, url, user, password, database, timeout=15):
        self.url, self.user, self.password, self.database, self.timeout = url, user, password, database, timeout

    def rows(self, sql, params=None):
        q = urllib.parse.urlencode({"param_" + k: v for k, v in (params or {}).items()})
        req = urllib.request.Request(self.url + "?" + q, data=(sql + " FORMAT JSONEachRow").encode(), method="POST",
                                     headers={"X-ClickHouse-User": self.user, "X-ClickHouse-Key": self.password, "X-ClickHouse-Database": self.database})
        with urllib.request.urlopen(req, timeout=self.timeout) as r:
            return [json.loads(x) for x in r.read().decode().splitlines() if x.strip()]


EVENT_COLS = "id, received_at, pid, ppid, comm, type, kind, score, alert, reasons, file, daddr, dport, host, machine_id, customer_id, agent, args"
_I = lambda v: int(v) if v not in (None, "") else 0


def get_event(ch, event_id, tenant=None):
    """One source event, tenant-scoped. tenant=None means operator."""
    sql = "SELECT %s FROM ghost_events WHERE id = {id:UInt64}" % EVENT_COLS
    params = {"id": int(event_id)}
    if tenant is not None:
        sql += " AND customer_id = {t:String}"; params["t"] = tenant
    r = ch.rows(sql + " LIMIT 1", params)
    return _norm(r[0]) if r else None


def _norm(e):
    e = dict(e)
    for k in ("id", "received_at", "pid", "ppid", "score", "dport"):
        e[k] = _I(e.get(k))
    e["alert"] = bool(e.get("alert")) and e.get("alert") not in ("false", "0")
    return e


def _machine(ch, focus, window):
    """Alert rows are not always tagged with the machine that produced them (the alert writer leaves machine_id empty on this deployment),
    while the raw telemetry is. An untagged alert takes the machine of the raw events with the same tenant and pid in the window;
    if none is found it stays untagged and only untagged rows are read."""
    if focus["machine_id"]:
        return focus["machine_id"]
    r = ch.rows("SELECT machine_id FROM ghost_events WHERE customer_id = {c:String} AND machine_id != '' AND pid = {p:UInt32} AND ppid = {pp:UInt32} "
                "AND received_at BETWEEN {lo:UInt64} AND {hi:UInt64} GROUP BY machine_id LIMIT 2",
                {"c": focus["customer_id"], "p": focus["pid"], "pp": focus["ppid"], "lo": max(0, focus["received_at"] - window), "hi": focus["received_at"] + window})
    return r[0]["machine_id"] if len(r) == 1 else ""          # two machines with the same pid and parent: ambiguous, so do not guess


def _same_machine(machine):
    """SQL predicate: events of that machine, plus untagged alert rows of the tenant (which belong to no known machine)."""
    return "(machine_id = {m:String} OR kind != 'raw')" if machine else "machine_id = {m:String}"


def build_timeline(ch, alert_id, tenant=None, window=120, limit=400):
    """Ordered events around one alert on the same machine: the focus process, its parent, its children, and every alert.
    Raw telemetry from unrelated processes is left out on purpose (it is millions of rows); the graph covers it by structure."""
    focus = get_event(ch, alert_id, tenant)
    if focus is None:
        return None
    m = _machine(ch, focus, window)
    rows = ch.rows(
        ("SELECT %s FROM ghost_events WHERE customer_id = {c:String} AND " % EVENT_COLS) + _same_machine(m) + " AND received_at BETWEEN {lo:UInt64} AND {hi:UInt64} "
        "AND (pid = {p:UInt32} OR pid = {pp:UInt32} OR ppid = {p:UInt32} OR kind != 'raw') "
        "ORDER BY abs(toInt64(received_at) - toInt64({t:UInt64})), id LIMIT {n:UInt32}",
        {"c": focus["customer_id"], "m": m, "lo": max(0, focus["received_at"] - window), "hi": focus["received_at"] + window,
         "p": focus["pid"], "pp": focus["ppid"], "t": focus["received_at"], "n": int(limit) + 1})
    ev = sorted((_norm(x) for x in rows), key=lambda e: (e["received_at"], e["id"]))
    cut = len(ev) > limit
    if cut:                                                       # keep the events closest to the alert, then show them in time order
        ev = sorted(sorted(ev, key=lambda e: abs(e["received_at"] - focus["received_at"]))[:limit], key=lambda e: (e["received_at"], e["id"]))
    return {"focus_id": focus["id"], "window_s": window, "truncated": cut,
            "events": [{"id": e["id"], "received_at": e["received_at"], "pid": e["pid"], "ppid": e["ppid"], "comm": e["comm"], "type": e["type"], "kind": e["kind"],
                        "score": e["score"], "alert": e["alert"], "reason": e["reasons"], "file": e["file"],
                        "peer": ("%s:%s" % (e["daddr"], e["dport"])) if e["daddr"] not in SKIP_ADDR else ""} for e in ev]}


def build_graph(ch, alert_id, tenant=None, window=120, max_nodes=150, row_cap=30000):
    focus = get_event(ch, alert_id, tenant)
    if focus is None:
        return None
    m = _machine(ch, focus, window)
    base = {"c": focus["customer_id"], "m": m, "lo": max(0, focus["received_at"] - window), "hi": focus["received_at"] + window}
    where = "customer_id = {c:String} AND " + _same_machine(m) + " AND received_at BETWEEN {lo:UInt64} AND {hi:UInt64}"
    # 1. Who spawned whom: one row per pid, however many events it produced (a busy machine writes hundreds of thousands of events a minute,
    #    so reading raw rows in time order would never reach the alert). The newest parent seen in the window wins.
    ppid_of = {}
    for r in ch.rows("SELECT pid, argMax(ppid, received_at) AS parent FROM ghost_events WHERE " + where + " AND ppid != 0 GROUP BY pid LIMIT 500000", base):
        ppid_of[_I(r["pid"])] = _I(r["parent"])
    children = defaultdict(set)
    for p, pp in ppid_of.items():
        children[pp].add(p)
    fp = focus["pid"]
    up, cur = [fp], fp
    if not ppid_of.get(fp) and focus["ppid"]:
        ppid_of[fp] = focus["ppid"]                              # the alert itself names its parent
    while len(up) <= MAX_DEPTH_UP and ppid_of.get(cur) and ppid_of[cur] not in up:
        cur = ppid_of[cur]; up.append(cur)
    down, frontier = set(), {fp}
    for _ in range(MAX_DEPTH_DOWN):
        frontier = {c for p in frontier for c in children.get(p, ())} - down - set(up)
        down |= frontier
    lineage = list(dict.fromkeys(up + sorted(down)))[:MAX_LINEAGE_PIDS]
    # 2. Events of the lineage only, nearest to the alert first, capped.
    in_list = ",".join(str(int(x)) for x in lineage)           # integers only, never free text
    rows = ch.rows(("SELECT %s FROM ghost_events WHERE " % EVENT_COLS) + where + " AND pid IN (" + in_list + ") "
                   "ORDER BY abs(toInt64(received_at) - toInt64({t:UInt64})), id LIMIT {n:UInt32}", dict(base, t=focus["received_at"], n=row_cap))
    ev = sorted((_norm(r) for r in rows), key=lambda e: (e["received_at"], e["id"]))
    by_pid = defaultdict(list)
    for e in ev:
        by_pid[e["pid"]].append(e)

    nodes, edges = {}, {}
    def proc_node(pid):
        evs = by_pid.get(pid, [])
        names = Counter(e["comm"] for e in evs if e["comm"])
        alerts = [e for e in evs if e["alert"] or e["kind"] != "raw"]
        nodes["p:%d" % pid] = {
            "id": "p:%d" % pid, "kind": "process", "label": names.most_common(1)[0][0] if names else "pid %d (no events in window)" % pid, "pid": pid,
            "events": len(evs), "observed_events": len(evs) > 0, "max_score": max((e["score"] for e in evs), default=0), "focus": pid == fp,
            "first": evs[0]["received_at"] if evs else None, "last": evs[-1]["received_at"] if evs else None, "more": 0,
            "evidence": [{"id": a["id"], "type": a["type"], "score": a["score"], "reason": (a["reasons"] or "")[:160]} for a in sorted(alerts, key=lambda a: -a["score"])[:5]]}

    for pid in lineage:
        proc_node(pid)
    for pid in lineage:                                          # spawn edges: parent -> child, evidence = the child's first event
        pp = ppid_of.get(pid)
        if pp in lineage and by_pid.get(pid):
            edges["s:%d>%d" % (pp, pid)] = {"id": "s:%d>%d" % (pp, pid), "source": "p:%d" % pp, "target": "p:%d" % pid, "kind": "spawn", "observed": True,
                                            "count": 1, "evidence_event_id": by_pid[pid][0]["id"]}
    for pid in lineage:                                          # leaves: network peers and files, strongest first, capped per process
        net, files = Counter(), Counter(); first = {}
        for e in by_pid.get(pid, []):
            if e["daddr"] not in SKIP_ADDR:
                k = ("%s:%d" % (e["daddr"], e["dport"]), "connect"); net[k] += 1; first.setdefault(k, e["id"])
            if e["kind"] == "raw" and e["file"] and e["type"] in FILE_TYPES:
                k = (e["file"], "file"); files[k] += 1; first.setdefault(k, e["id"])
        for pool in (net, files):
            ranked = pool.most_common()
            for (label, kind), n in ranked[:PER_PROCESS_LEAVES]:
                nid = ("n:" if kind == "connect" else "f:") + label
                nodes.setdefault(nid, {"id": nid, "kind": "network" if kind == "connect" else "file", "label": label, "events": 0})
                nodes[nid]["events"] += n
                eid = "%s>%s" % ("p:%d" % pid, nid)
                edges[eid] = {"id": eid, "source": "p:%d" % pid, "target": nid, "kind": kind, "observed": True, "count": n, "evidence_event_id": first[(label, kind)]}
            nodes["p:%d" % pid]["more"] += max(0, len(ranked) - PER_PROCESS_LEAVES)

    truncated = 0
    if len(nodes) > max_nodes:                                   # keep processes; drop the quietest leaves first
        leaves = sorted((n for n in nodes.values() if n["kind"] != "process"), key=lambda n: n["events"])
        for n in leaves[:len(nodes) - max_nodes]:
            del nodes[n["id"]]; truncated += 1
        edges = {k: e for k, e in edges.items() if e["source"] in nodes and e["target"] in nodes}
    return {"focus": {"event_id": focus["id"], "pid": fp, "comm": focus["comm"], "type": focus["type"], "score": focus["score"], "received_at": focus["received_at"],
                      "reason": (focus["reasons"] or "")[:200]},
            "window_s": window, "nodes": list(nodes.values()), "edges": list(edges.values()), "truncated_nodes": truncated,
            "note": "Built from telemetry inside the window only; a process whose events fall outside it appears without detail. All links are observed, none inferred."}


def endpoint_profile(ch, tenant_id, endpoint_id, span=3600, bucket=300, drift_span=6 * 3600):
    """What one enrolled machine has been doing, from its own telemetry: activity over time, busiest processes, network peers, alerts, and
    processes that are new compared with the preceding hours. Every figure is a count of stored events; nothing is modelled here."""
    base = {"c": tenant_id, "m": endpoint_id}
    last = ch.rows("SELECT max(received_at) AS t, count() AS n FROM ghost_events WHERE customer_id = {c:String} AND machine_id = {m:String} "
                   "AND kind = 'raw' AND received_at > {floor:UInt64}", dict(base, floor=0))
    hi = _I(last[0]["t"]) if last else 0
    if not hi:
        return {"has_telemetry": False, "span_s": span}
    lo = max(0, hi - span + 1)                                 # inclusive window: the newest event always lands in the last bucket
    w = dict(base, lo=lo, hi=hi, b=bucket)
    raw = "customer_id = {c:String} AND machine_id = {m:String} AND kind = 'raw' AND received_at BETWEEN {lo:UInt64} AND {hi:UInt64}"
    series = ch.rows("SELECT intDiv(received_at - {lo:UInt64}, {b:UInt64}) AS i, count() AS n FROM ghost_events WHERE " + raw + " GROUP BY i ORDER BY i", w)
    procs = ch.rows("SELECT comm, count() AS events, uniqExact(pid) AS pids FROM ghost_events WHERE " + raw + " GROUP BY comm ORDER BY events DESC LIMIT 10", w)
    peers = ch.rows("SELECT daddr, dport, count() AS events FROM ghost_events WHERE " + raw + " AND daddr NOT IN ('', '0.0.0.0', '::') "
                    "GROUP BY daddr, dport ORDER BY events DESC LIMIT 10", w)
    types = ch.rows("SELECT type, count() AS events FROM ghost_events WHERE " + raw + " GROUP BY type ORDER BY events DESC LIMIT 8", w)
    al = "customer_id = {c:String} AND kind != 'raw' AND received_at BETWEEN {lo:UInt64} AND {hi:UInt64}"
    tagged = ch.rows("SELECT count() AS n, max(score) AS top FROM ghost_events WHERE " + al + " AND machine_id = {m:String}", w)
    untagged = ch.rows("SELECT count() AS n, max(score) AS top FROM ghost_events WHERE " + al + " AND machine_id = ''", w)
    seen_before = ch.rows("SELECT comm FROM ghost_events WHERE customer_id = {c:String} AND machine_id = {m:String} AND kind = 'raw' "
                          "AND received_at BETWEEN {dlo:UInt64} AND {lo:UInt64} GROUP BY comm", dict(w, dlo=max(0, lo - drift_span)))
    known = {x["comm"] for x in seen_before}
    new = [] if not known else [{"comm": x["comm"], "events": _I(x["events"])} for x in procs if x["comm"] not in known]
    n = max(1, span // bucket)
    counts = [0] * n
    for x in series:
        i = _I(x["i"])
        if 0 <= i < n:
            counts[i] = _I(x["n"])
    return {"has_telemetry": True, "span_s": span, "bucket_s": bucket, "last_event_at": hi, "activity": counts,
            "processes": [{"comm": x["comm"], "events": _I(x["events"]), "pids": _I(x["pids"])} for x in procs],
            "peers": [{"addr": x["daddr"], "port": _I(x["dport"]), "events": _I(x["events"])} for x in peers],
            "types": [{"type": x["type"], "events": _I(x["events"])} for x in types],
            "alerts": {"tagged": _I(tagged[0]["n"]) if tagged else 0, "tagged_top_score": _I(tagged[0]["top"]) if tagged else 0,
                       "untagged": _I(untagged[0]["n"]) if untagged else 0, "untagged_top_score": _I(untagged[0]["top"]) if untagged else 0},
            "new_processes": new, "drift_compared_s": drift_span, "drift_known": bool(known)}
