"""GIE-03: turn a CONTROLLED LAB CAPTURE into a labelled dataset.

Inputs
  events.jsonl   what the real agents sent, exported from ghost_events for the lab hosts (one JSON object per line: ts, type, comm, args, file/path, daddr,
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
            p.update(platform=s.get("platform", ""), operator=s.get("operator", ""))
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


def build_rows(events_path, capture_path, window_s=WINDOW_S):
    cat = L.catalogue()
    per = periods(capture_path, cat)
    seen, by_host = set(), {}
    stats = {"events": 0, "duplicates": 0, "hosts_without_periods": 0, "dropped": {}, "rows": 0}
    for e in _jsonl(events_path):
        stats["events"] += 1
        u = e.get("event_uuid")
        if u:
            if u in seen:
                stats["duplicates"] += 1
                continue
            seen.add(u)
        h = e.get("machine_id") or e.get("host")
        if h in per:
            by_host.setdefault(h, []).append(e)
        else:
            stats["hosts_without_periods"] += 1
    rows = []

    def drop(why):
        stats["dropped"][why] = stats["dropped"].get(why, 0) + 1

    for host, ps in per.items():
        evs = by_host.get(host, [])
        plat = next((p["platform"] for p in ps if p["platform"]), "")
        t0, t1 = min(p["start"] for p in ps), max(p["end"] for p in ps)
        buckets = {}
        for e in evs:
            ts = e.get("ts")
            if not isinstance(ts, (int, float)) or isinstance(ts, bool):
                drop("event_without_time")
                continue
            sec = ts / 1e9 if ts > 1e12 else float(ts)
            if t0 - GUARD_S <= sec <= t1 + GUARD_S:
                buckets.setdefault(int((sec - t0) // window_s), []).append(e)
        n = int((t1 - t0) // window_s) + 1
        for i in range(n):
            ws = t0 + i * window_s
            we = ws + window_s
            p, why = _label(ws, we, ps)
            if p is None:
                drop(why)
                continue
            if i not in buckets:
                drop("no_events_from_host")          # silence is not 'benign': the agent may have been down
                continue
            w = L.V2.WindowV2(host, plat or "unknown", window_start=ws, window_sec=window_s)
            for e in buckets[i]:
                w.add_event(e)
            if not w.usable_for_training():
                drop("degraded_window:" + ",".join(sorted(set(w.quality()) & {"telemetry_loss", "clock_skew", "unknown_platform"})))
                continue
            v, o, q = w.compute()
            label = p["label"] if why == "labelled" else "uncertain"
            rec = D.FR.import_record(D.FR.writer_record_v2(v, o, ws, "observed", q, machine_id=host, platform=plat, entity=p["run_id"]))
            prov = {"kind": "ground_truth_scenario", "reviewer": p["operator"] or None, "evidence": "declared %s run %s (%s)" % (p["kind"], p["run_id"], why),
                    "ts": None, "confidence": 1.0 if why == "labelled" else 0.0}
            rows.append(D.Row(rec, label, prov, host, p["run_id"], p["family"], p["attack"]))
    stats["rows"] = len(rows)
    return rows, stats


def build_dataset(out_dir, events_path, capture_path, dataset_id, version="1", **kw):
    rows, stats = build_rows(events_path, capture_path, **kw)
    if not rows:
        raise CaptureError("no labelled windows: nothing to write (%s)" % json.dumps(stats["dropped"]))
    man = D.write_dataset(
        out_dir, rows, dataset_id=dataset_id, version=version, source_kind="observed_lab", source="lab capture: " + os.path.basename(events_path) + " + " + os.path.basename(capture_path),
        license="owner's own lab data", schema_id="ghost.behaviour.v2",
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
    a = ap.parse_args()
    try:
        _, st = build_dataset(a.out, a.events, a.capture, a.id)
    except (CaptureError, D.BadRow) as ex:
        sys.exit("refused: %s" % ex)
    print(json.dumps(st, indent=2, sort_keys=True))
