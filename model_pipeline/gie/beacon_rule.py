"""GIE: a transparent rule for timer-driven call-outs ("beacons"), evaluated OFFLINE on a lab capture. Not wired to live scoring.

A per-window anomaly model cannot see a slow beacon (2 to 3 connections per 15 s window). The classic signal is longer: the SAME destination contacted again and
again at near-constant intervals for minutes. For each (host, destination) the rule builds segments of consecutive connections whose gaps are all at most
MAX_GAP_S, and flags a segment with at least MIN_CONNECTS connections whose gaps are regular (std/mean <= MAX_CV). Loopback and empty destinations are ignored;
connections closer than DEDUP_S are one connection; the mean gap must be at least MIN_MEAN_GAP_S and the segment must last at least MIN_DURATION_S (fast bursts of page loads and downloads, and short bursts, are not beacons) (a connect and its accept both report the same address).

  python3 -m model_pipeline.gie.beacon_rule --events events_win.jsonl --capture capture_win.jsonl [--host win-test-01]

Prints, per scenario, how many declared runs contain a flagged segment, and for BENIGN runs which destinations (shortened to a.b.c.x) were flagged and at what interval,
so a false alarm can be explained (and a destination allow-listed through the signed suppression policy) instead of guessed."""
import argparse
import json
import math
import sys
from collections import defaultdict

MIN_CONNECTS = 8
MAX_GAP_S = 30.0
MAX_CV = 0.30
MIN_MEAN_GAP_S = 2.0          # a timer, not a burst: page loads and downloads open connections every 0.5 to 1 s (capture history, 25 Dec)
MIN_DURATION_S = 60.0         # "for minutes": a call-out that lasts under a minute is not a beacon
DEDUP_S = 0.5


def is_local(dst):
    d = (dst or "").strip()
    return (not d) or d.startswith("127.") or d in ("::1", "0.0.0.0", "localhost")


def segments(times, min_connects=MIN_CONNECTS, max_gap=MAX_GAP_S, max_cv=MAX_CV, dedup=DEDUP_S, min_mean_gap=MIN_MEAN_GAP_S, min_duration=MIN_DURATION_S):
    """times: seconds (any clock; only differences matter). -> [(start, end, n, mean_gap, cv)] for regular segments."""
    ts = []
    for t in sorted(times):
        if not ts or t - ts[-1] >= dedup:
            ts.append(t)
    out, cur = [], []

    def close():
        if len(cur) >= min_connects:
            gaps = [b - a for a, b in zip(cur, cur[1:])]
            m = sum(gaps) / len(gaps)
            cv = math.sqrt(sum((g - m) ** 2 for g in gaps) / len(gaps)) / m if m > 0 else 99.0
            if cv <= max_cv and m >= min_mean_gap and cur[-1] - cur[0] >= min_duration:
                out.append((cur[0], cur[-1], len(cur), m, cv))

    for t in ts:
        if cur and t - cur[-1] > max_gap:
            close()
            cur = []
        cur.append(t)
    close()
    return out


def flagged_segments(events, host=None, min_connects=MIN_CONNECTS, max_gap=MAX_GAP_S, max_cv=MAX_CV, min_mean_gap=MIN_MEAN_GAP_S, min_duration=MIN_DURATION_S):
    """events: dicts with type net_connect, destination in daddr/path/file, agent time in ts (ns or s) or ts_agent. -> {(host, dst): [segments with wall start/end]}"""
    by = defaultdict(list)
    for e in events:
        if (e.get("type") or "") not in ("net_connect", "connect", "tcp_connect"):
            continue
        h = e.get("machine_id") or e.get("host")
        if host and h != host:
            continue
        dst = e.get("daddr") or e.get("path") or e.get("file") or ""
        if is_local(dst):
            continue
        raw = e.get("ts_agent", e.get("ts"))
        try:
            raw = float(raw)
        except (TypeError, ValueError):
            continue
        agent = raw / 1e9 if raw > 1e12 else raw
        wall = e.get("wall")
        wall = float(wall) if wall is not None else agent
        by[(h, dst)].append((agent, wall))
    res = {}
    for k, pts in by.items():
        pts.sort()
        offset = sum(w - a for a, w in pts) / len(pts)          # agent clock -> platform time, for placing a segment in a declared run
        segs = [(s + offset, e + offset, n, m, cv) for s, e, n, m, cv in segments([a for a, _ in pts], min_connects, max_gap, max_cv, DEDUP_S, min_mean_gap, min_duration)]
        if segs:
            res[k] = segs
    return res


def short(dst):
    p = dst.split(".")
    return ".".join(p[:3] + ["x"]) if len(p) == 4 else dst[:12]


def evaluate(events_path, capture_path=None, host=None, list_all=False, **limits):
    events = []
    with open(events_path, encoding="utf-8") as fh:
        for line in fh:
            if line.strip():
                events.append(json.loads(line))
    runs = {}
    if capture_path:
        with open(capture_path, encoding="utf-8") as fh:
            for line in fh:
                r = json.loads(line) if line.strip() else {}
                if r.get("run_id") and (host is None or r.get("host") == host):
                    runs.setdefault(r["run_id"], {"scenario": r.get("scenario_id")})[r["kind"]] = r["t"]
    flagged = flagged_segments(events, host, **limits)
    per = defaultdict(lambda: [0, 0])
    notes = defaultdict(lambda: defaultdict(list))
    for rid, r in runs.items():
        if "run_start" not in r or "run_end" not in r:
            continue
        a, b = r["run_start"], r["run_end"]
        hits = [(k[1], s) for k, ss in flagged.items() for s in ss if a <= (s[0] + s[1]) / 2 <= b]
        sc = r["scenario"]
        per[sc][1] += 1
        if hits:
            per[sc][0] += 1
            for dst, s in hits:
                notes[sc][short(dst)].append("%d conns every %.1f s (cv %.2f)" % (s[2], s[3], s[4]))
    lines = ["scenario | runs with a flagged beacon-like segment / runs"]
    for sc in sorted(per):
        lines.append("  %s | %d/%d" % (sc, per[sc][0], per[sc][1]))
    benign = {sc: d for sc, d in notes.items() if sc.startswith("benign") or sc.startswith("baseline")}
    if benign:
        lines.append("flagged destinations inside BENIGN runs (shortened):")
        for sc, d in sorted(benign.items()):
            for dst, why in sorted(d.items()):
                lines.append("  %s | %s | %s" % (sc, dst, why[0]))
    if list_all:
        import datetime
        tz = datetime.timezone(datetime.timedelta(hours=5, minutes=30))
        lines.append("every flagged segment: destination (shortened) | start (IST) | connections | mean gap s | cv")
        rows = sorted(((s[0], k[1], s) for k, ss in flagged.items() for s in ss))
        for _, d, s_ in rows:
            lines.append("  %s | %s | %d | %.1f | %.2f" % (short(d), datetime.datetime.fromtimestamp(s_[0], tz).strftime("%d %H:%M"), s_[2], s_[3], s_[4]))
    out_n = sum(len(v) for v in flagged.values())
    lines.append("segments flagged in total (whole capture, inside or outside declared runs): %d" % out_n)
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--events", required=True)
    ap.add_argument("--capture", default=None, help="optional: declared runs; without it only the flagged segments are listed")
    ap.add_argument("--host", default=None)
    ap.add_argument("--list", action="store_true", help="list every flagged segment")
    ap.add_argument("--min-connects", type=int, default=MIN_CONNECTS)
    ap.add_argument("--max-gap", type=float, default=MAX_GAP_S)
    ap.add_argument("--max-cv", type=float, default=MAX_CV)
    ap.add_argument("--min-mean-gap", type=float, default=MIN_MEAN_GAP_S)
    ap.add_argument("--min-duration", type=float, default=MIN_DURATION_S)
    a = ap.parse_args(argv)
    print(evaluate(a.events, a.capture, a.host, a.list or not a.capture, min_connects=a.min_connects, max_gap=a.max_gap, max_cv=a.max_cv, min_mean_gap=a.min_mean_gap, min_duration=a.min_duration))


if __name__ == "__main__":
    main()
