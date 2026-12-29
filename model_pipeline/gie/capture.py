"""GIE-03: turn a CONTROLLED LAB CAPTURE into a labelled dataset.

Inputs
  events.jsonl   (sorted by `wall`) what the real agents sent, exported from ghost_events for the lab hosts (one JSON object per line: wall = epoch seconds when the platform received it, ts, type, comm, args, file/path, daddr,
                 pid, ppid, flags, machine_id, event_uuid, optional platform). Nothing is generated here.
  capture.jsonl  written by the lab runner while it ran: {"kind": "baseline_start"|"baseline_end"|"run_start"|"run_end", "host", "platform", "t" (epoch s),
                 "scenario_id" (run_*), "run_id" (run_*), "operator"}.  Only periods the operator DECLARED are labelled; everything else is ignored.

Labelling (conservative on purpose)
  * a window fully inside a declared run takes that scenario's label from scenarios_v1.json; fully inside a declared clean baseline it is benign
  * a window touching a run's edge or inside GUARD seconds after it is `uncertain` (kept, never trusted: effects trail the action)
  * a window outside every declared period is dropped; a window with no events from the host at all is dropped (silence is not 'benign')
  * windows with telemetry loss, clock skew or an unknown platform are dropped (a degraded window must not be read as a quiet one)
  * events are de-duplicated by event_uuid before windowing (a replayed stream must not double a run)
Provenance is ground_truth_scenario (the operator started the scenario), sample_kind `observed`, source_kind `observed_lab`."""
from __future__ import annotations

import json
import os
import sys

from . import dataset as D
from . import lab as L

WINDOW_S = 15.0
GUARD_S = 30.0


def _int(x):
    try:
        return int(x)
    except (TypeError, ValueError):
        return 0


class CaptureError(ValueError):
    pass


def _jsonl(path):
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if line:
                try:
                    yield json.loads(line)
                except ValueError:
                    raise CaptureError("%s line %d is not JSON" % (path, n))


def periods(capture_path, catalogue):
    """-> {host: [dict(start,end,scenario_id,run_id,label,family,attack,platform,operator,kind)]}. Unbalanced or unknown entries are an error, not a guess."""
    sc = {s["id"]: s for s in catalogue["scenarios"]}
    open_, out = {}, {}
    for r in _jsonl(capture_path):
        k, host, t = r.get("kind"), r.get("host"), r.get("t")
        if k not in ("baseline_start", "baseline_end", "run_start", "run_end") or not host or not isinstance(t, (int, float)):
            raise CaptureError("bad capture entry: %r" % (r,))
        key = (host, "baseline" if k.startswith("baseline") else r.get("run_id"))
        if k.endswith("_start"):
            if key in open_:
                raise CaptureError("period %s started twice" % (key,))
            if k == "run_start" and (r.get("scenario_id") not in sc or not r.get("run_id")):
                raise CaptureError("unknown scenario or missing run_id: %r" % (r,))
            open_[key] = dict(r, start=float(t))
        else:
            s = open_.pop(key, None)
            if s is None:
                raise CaptureError("period %s ended but never started" % (key,))
            if t <= s["start"]:
                raise CaptureError("period %s ends before it starts" % (key,))
            if k == "baseline_end":
                p = dict(start=s["start"], end=float(t), scenario_id="baseline_clean", run_id="baseline@%s@%d" % (host, int(s["start"])), label="benign",
                         family="baseline", attack="", kind="baseline")
            else:
                c = sc[s["scenario_id"]]
                p = dict(start=s["start"], end=float(t), scenario_id=c["id"], run_id=s["run_id"], label=c["label"], family=c["family"], attack=c.get("attack") or "", kind="run")
            p.update(platform=s.get("platform", ""), operator=s.get("operator", ""), pid=s.get("pid"))
            out.setdefault(host, []).append(p)
    if open_:
        raise CaptureError("periods never closed: %s" % sorted(map(str, open_)))
    return out


def _label(ws, we, ps):
    inside = [p for p in ps if p["start"] <= ws and we <= p["end"]]
    if len(inside) == 1:
        return inside[0], "labelled"
    if len(inside) > 1:
        return None, "overlapping_periods"
    for p in ps:
        if ws < p["end"] + GUARD_S and we > p["start"]:
            return p, "edge"
    return None, "outside_declared"


def build_rows(events_path, capture_path, window_s=WINDOW_S, exclude=(), scope="host", schema="v2", catalogue=None, prov_kind="ground_truth_scenario"):
    """Streams events (input must be sorted by ts: export with ORDER BY ts). One 15 s window per host is open at a time, so memory does not grow with the capture."""
    cat = catalogue or L.catalogue()
    per = periods(capture_path, cat)
    ex = set(exclude)
    unknown = ex - {x["id"] for x in cat["scenarios"]}
    if unknown:
        raise CaptureError("unknown scenario in exclude: %s" % sorted(unknown))
    # an excluded run is treated as undeclared (its windows are dropped), never relabelled: used when the agent could not see the scenario's signal
    per = {h: [p for p in ps if p["scenario_id"] not in ex] for h, ps in per.items()}
    per = {h: ps for h, ps in per.items() if ps}
    if scope not in ("host", "runner_tree"):
        raise CaptureError("scope must be host or runner_tree")
    if schema not in ("v2", "v3", "v4", "v5"):
        raise CaptureError("schema must be v2, v3, v4 or v5")
    WindowCls = {"v2": L.V2.WindowV2, "v3": L.V2.WindowV3, "v4": L.V2.WindowV4, "v5": L.V2.WindowV5}[schema]
    write_rec = {"v2": D.FR.writer_record_v2, "v3": D.FR.writer_record_v3, "v4": D.FR.writer_record_v4, "v5": D.FR.writer_record_v5}[schema]
    # runner_tree: only events of the process tree that the lab runner started count. On a machine that runs a whole platform the host-wide totals
    # (about 1,700 events/s on the lab VM) are far larger than a simulation's footprint, so a host-wide window cannot show it.
    root = {h: next((p["pid"] for p in ps if p.get("pid")), None) for h, ps in per.items()}
    tree = {h: ({int(root[h])} if root[h] else set()) for h in per}
    seen = set()
    stats = {"events": 0, "out_of_scope_events": 0, "duplicates": 0, "hosts_without_periods": 0, "dropped": {}, "rows": 0}
    rows = []
    t0 = {h: min(p["start"] for p in ps) for h, ps in per.items()}
    t1 = {h: max(p["end"] for p in ps) for h, ps in per.items()}
    plat = {h: next((p["platform"] for p in ps if p["platform"]), "") for h, ps in per.items()}
    cur = {}          # host -> [bucket index, WindowV2]
    done = {h: set() for h in per}   # buckets that had events

    def drop(why):
        stats["dropped"][why] = stats["dropped"].get(why, 0) + 1

    def finish(host, i, w):
        ws = t0[host] + i * window_s
        p, why = _label(ws, ws + window_s, per[host])
        if p is None:
            return drop(why)
        if not w.usable_for_training():
            return drop("degraded_window:" + ",".join(sorted(set(w.quality()) & {"telemetry_loss", "clock_skew", "unknown_platform"})))
        v, o, q = w.compute()
        label = p["label"] if why == "labelled" else "uncertain"
        rec = D.FR.import_record(write_rec(v, o, ws, "observed", q, machine_id=host, platform=plat[host], entity=p["run_id"]))
        prov = {"kind": prov_kind, "reviewer": p["operator"] or None, "evidence": "declared %s run %s (%s)" % (p["kind"], p["run_id"], why),
                "ts": None, "confidence": 1.0 if why == "labelled" else 0.0}
        rows.append(D.Row(rec, label, prov, host, p["run_id"], p["family"], p["attack"]))

    for e in _jsonl(events_path):
        stats["events"] += 1
        u = e.get("event_uuid")
        if u:
            if u in seen:
                stats["duplicates"] += 1
                continue
            seen.add(u)
        h = e.get("machine_id") or e.get("host")
        if h not in per:
            stats["hosts_without_periods"] += 1
            continue
        # Time source: `wall` (epoch seconds when the platform received the event) when the export provides it, else `ts`.
        # The Linux agent's `ts` is a boot-relative clock (about 3 hours after boot, not an epoch time), so it cannot place an event in a window.
        if scope == "runner_tree":
            pid, ppid = _int(e.get("pid")), _int(e.get("ppid"))
            t_ = tree[h]
            if not root[h] and "capture_" in (e.get("args") or "") and ("capture_linux.sh" in e["args"] or "capture_windows.ps1" in e["args"]) and pid:
                root[h] = pid; t_.add(pid)          # older capture logs carry no runner pid: find the runner by its own command line
            if pid and pid not in t_ and ppid and ppid in t_:
                t_.add(pid)
            in_tree = bool(pid) and pid in t_
            if (e.get("type") or "") in ("exit", "process_exit") and pid and pid != root[h]:
                t_.discard(pid)
            if not in_tree:
                stats["out_of_scope_events"] += 1
                continue
        c_ = e.get("coalesced")                           # ClickHouse may quote integers; a number the feature code cannot read would silently count as 1
        if isinstance(c_, str) and c_.strip().isdigit():
            e["coalesced"] = int(c_)
        raw = e.get("ts")                                  # the agent's own clock, kept for gap measurements (`ts` below becomes platform time)
        if isinstance(raw, str) and raw.strip().isdigit():
            raw = int(raw)
        e["ts_agent"] = raw if isinstance(raw, (int, float)) and not isinstance(raw, bool) else None
        ts = e.get("wall")
        if ts is None:
            ts = e.get("ts")
        if isinstance(ts, str) and ts.strip().replace(".", "", 1).isdigit():   # ClickHouse quotes 64-bit integers in JSON
            ts = float(ts) if "." in ts else int(ts)
        if not isinstance(ts, (int, float)) or isinstance(ts, bool):
            drop("event_without_time")
            continue
        sec = ts / 1e9 if ts > 1e12 else float(ts)
        if not (1.5e9 <= sec <= 4e9):
            drop("event_time_not_a_wall_clock")          # a boot-relative or garbage time must never be placed in a window
            continue
        e["ts"] = sec                                      # the window extractor checks lateness/skew against this
        if not (t0[h] - GUARD_S <= sec <= t1[h] + GUARD_S):
            continue
        i = int((sec - t0[h]) // window_s)
        c = cur.get(h)
        if c is not None and i < c[0]:
            drop("out_of_order_event")             # input must be sorted by ts; a few are tolerated, many mean a bad export
            continue
        if c is None or i != c[0]:
            if c is not None:
                finish(h, c[0], c[1])
            ws = t0[h] + i * window_s
            c = cur[h] = [i, WindowCls(h, plat[h] or "unknown", window_start=ws, window_sec=window_s)]
            done[h].add(i)
        c[1].add_event(e)
    for h, c in cur.items():
        finish(h, c[0], c[1])
    for h, ps in per.items():                      # windows with no events at all
        for i in range(int((t1[h] - t0[h]) // window_s) + 1):
            if i in done[h]:
                continue
            ws = t0[h] + i * window_s
            p, why = _label(ws, ws + window_s, ps)
            drop("no_events_from_host" if p is not None else why)   # silence is not 'benign': the agent may have been down
    if scope == "runner_tree" and any(not root[h] for h in per):
        raise CaptureError("runner_tree scope: no runner process found for %s (give the runner pid in the capture log)" % sorted(h for h in per if not root[h]))
    stats["rows"] = len(rows)
    stats["scope"] = scope
    return rows, stats


def build_dataset(out_dir, events_path, capture_path, dataset_id, version="1", source_kind="observed_lab", license_text="owner's own lab data", **kw):
    if source_kind == "public":
        kw.setdefault("prov_kind", "public_source")
    rows, stats = build_rows(events_path, capture_path, **kw)
    stats["excluded_scenarios"] = sorted(kw.get("exclude", ()))
    if not rows:
        raise CaptureError("no labelled windows: nothing to write (%s)" % json.dumps(stats["dropped"]))
    man = D.write_dataset(
        out_dir, rows, dataset_id=dataset_id, version=version, source_kind=source_kind, source=("public data: " if source_kind == "public" else "lab capture: ") + os.path.basename(events_path) + " + " + os.path.basename(capture_path),
        license=license_text, schema_id={"v3": "ghost.behaviour.v3", "v4": "ghost.behaviour.v4", "v5": "ghost.behaviour.v5"}.get(kw.get("schema"), "ghost.behaviour.v2"),
        transformations=["agent events (deduplicated by event_uuid) -> %.0f s windows -> WindowV2.compute -> labelled from the operator's declared periods" % WINDOW_S,
                         "guard %.0f s after each run -> uncertain; undeclared time dropped" % GUARD_S],
        limitations=["only the scenarios and hosts that were run: say nothing about attack types or machines not in the catalogue",
                     "harmless simulations, not live malware: real attacks can differ",
                     "labels are ground truth for what the operator started, not for background activity inside a run window"],
        extra={"capture_stats": stats})
    return man, stats


if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--events", required=True); ap.add_argument("--capture", required=True)
    ap.add_argument("--out", required=True); ap.add_argument("--id", required=True)
    ap.add_argument("--scope", default="host", choices=("host", "runner_tree"), help="runner_tree: only the process tree the lab runner started")
    ap.add_argument("--schema", default="v2", choices=("v2", "v3", "v4", "v5"), help="v3 adds net_gap_cv (connection-timing regularity); v4 adds exec_chain_ct (interpreter chain starting a downloader); v5 adds Windows file rename/delete rates")
    ap.add_argument("--exclude", default="", help="comma-separated scenario ids whose signal the agent could not see")
    ap.add_argument("--catalogue", default="", help="scenario catalogue JSON (public datasets: the one public_adapter writes)")
    ap.add_argument("--source-kind", default="observed_lab", choices=("observed_lab", "public"))
    ap.add_argument("--license", default="owner's own lab data", help="licence text recorded in the manifest (required wording for public data)")
    a = ap.parse_args()
    try:
        _, st = build_dataset(a.out, a.events, a.capture, a.id, exclude=tuple(x for x in a.exclude.split(",") if x), scope=a.scope, schema=a.schema,
                              catalogue=(json.load(open(a.catalogue)) if a.catalogue else None), source_kind=a.source_kind, license_text=a.license)
    except (CaptureError, D.BadRow) as ex:
        sys.exit("refused: %s" % ex)
    print(json.dumps(st, indent=2, sort_keys=True))
