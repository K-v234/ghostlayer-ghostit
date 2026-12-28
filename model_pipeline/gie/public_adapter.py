"""Public Windows datasets (ATLASv2, RADAR-style raw Sysmon, Splunk attack_data) -> the lab files the GIE pipeline already reads.
Reads Sysmon events as JSON lines (flat keys such as EventID/UtcTime/ProcessId/Image, or the nested Event.System/Event.EventData form) and writes
  events.jsonl   lab-format events (wall, ts, type, comm, path, args, file, daddr, pid, ppid, machine_id, event_uuid), in time order
  capture.jsonl  one run per interval you declare
  catalogue.json the scenario ids those runs use
Then build the dataset with the normal tool and mark it public:
  python3 -m model_pipeline.gie.capture --events E --capture C --catalogue K --source-kind public --license "<the dataset's licence>" --out D --id ID
The labels come ONLY from the intervals file you write from the dataset's own documentation: this tool never guesses what is an attack.
intervals.json: {"hosts": {"<host>": {"benign": [[t0, t1], ...], "attacks": [{"name": "s1", "family": "execution", "attack": "T1059", "t0": ..., "t1": ...}]}}}
(t0/t1: epoch seconds or ISO UTC text). Sysmon mapping: 1 process create -> process_exec, 3 network connect -> net_connect (destination in `file`, as the Windows
agent does), 11 file create -> file_write. Other event ids are skipped and counted. Fixtures in the tests are written from the documented Sysmon fields, NOT from
a real download. Needs no network.  python3 -m model_pipeline.gie.public_adapter --sysmon F [F ...] --intervals I --out DIR [--host NAME]"""
import argparse
import datetime
import hashlib
import heapq
import json
import os
import sys

EVENT_TYPE = {1: "process_exec", 3: "net_connect", 11: "file_write"}


class AdapterError(ValueError):
    pass


def _t(x):
    if isinstance(x, (int, float)):
        return float(x) / 1000.0 if x > 1e11 else float(x)
    if isinstance(x, str):
        s = x.strip().replace("Z", "+00:00").replace(" ", "T", 1)
        if "." in s:                                   # Sysmon XML has 7-9 fractional digits; Python reads at most 6
            head, rest = s.split(".", 1)
            frac = "".join(ch for ch in rest if ch.isdigit())
            tail = rest[len(frac):] if rest.startswith(frac) else ""
            s = head + "." + frac[:6] + tail
        try:
            d = datetime.datetime.fromisoformat(s)
        except ValueError:
            try:
                return float(x)
            except ValueError:
                raise AdapterError("unreadable time %r" % x)
        return (d if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)).timestamp()
    raise AdapterError("unreadable time %r" % (x,))


def _flat(r):
    ev = r.get("Event")
    if isinstance(ev, dict):
        out = {}
        out.update(ev.get("System") or {})
        out.update(ev.get("EventData") or {})
        return out
    return r


def _base(p):
    return (p or "").replace("\\", "/").rsplit("/", 1)[-1]


def _int(x):
    try:
        return int(str(x), 0)
    except (TypeError, ValueError):
        return 0


def convert(r, host=""):
    """One Sysmon record -> a lab event dict, or None for an event id we do not map."""
    f = _flat(r)
    eid = f.get("EventID")
    eid = _int(eid.get("#text") if isinstance(eid, dict) else eid)
    typ = EVENT_TYPE.get(eid)
    if typ is None:
        return None
    t = _t(f.get("UtcTime") or f.get("TimeCreated") or f.get("@timestamp") or f.get("time"))
    image = f.get("Image") or ""
    e = {"wall": t, "ts": t, "type": typ, "pid": _int(f.get("ProcessId")), "comm": _base(image), "machine_id": host or f.get("Computer") or ""}
    if typ == "process_exec":
        e.update(ppid=_int(f.get("ParentProcessId")), path=image, args=(f.get("CommandLine") or "")[:55])
    elif typ == "net_connect":
        e.update(file=f.get("DestinationIp") or "", daddr=f.get("DestinationIp") or "")
    else:
        e.update(path=f.get("TargetFilename") or "")
    e["event_uuid"] = hashlib.sha256(json.dumps(r, sort_keys=True).encode()).hexdigest()[:24]
    return e


def read_sysmon_xml(path):
    """Sysmon events exported as one <Events> element holding <Event> elements (the ATLASv2 layout). Yields flat dicts like the JSON form."""
    import xml.etree.ElementTree as ET
    for _, el in ET.iterparse(path, events=("end",)):
        if el.tag.rsplit("}", 1)[-1] != "Event":
            continue
        f = {}
        for ch in el.iter():
            tag = ch.tag.rsplit("}", 1)[-1]
            if tag == "EventID":
                f["EventID"] = (ch.text or "").strip()
            elif tag == "TimeCreated":
                f["UtcTime"] = ch.get("SystemTime")
            elif tag == "Computer":
                f["Computer"] = (ch.text or "").strip()
            elif tag == "Data" and ch.get("Name"):
                f[ch.get("Name")] = ch.text or ""
        el.clear()
        yield f


def _file_events(path, host, stats):
    """All mapped events of one XML file, sorted by time (the pipeline streams in time order)."""
    evs = []
    for f in read_sysmon_xml(path):
        e = convert(f, host)
        if e is None:
            stats["skipped_event_ids"] += 1
        else:
            evs.append(e)
    evs.sort(key=lambda e: (e["wall"], e["event_uuid"]))
    return evs


def adapt_atlas(root, out_dir, max_attack_min=60, attack_times=None):
    """ATLASv2 layout: <root>/data/{benign,attack}/{h1,h2}/sysmon/*.xml.
    Benign files are CUMULATIVE (benign-N holds days 1..N) and on h2 the last one runs into the attack day, so per host the benign events are merged, de-duplicated,
    cut at that host's first attack file and split into one run per UTC day. Each attack file (s1..s4, m1..m6) is one run spanning its first to last event;
    runs longer than max_attack_min are skipped (a long span is mostly background activity and would label it malicious). Attack files also hold the user's
    background activity, so the malicious label is coarse: it says 'an attack was running', not 'this event is malicious'.
    attack_times ({host: {scenario: [t0, t1]}}, the documented intervals): only those attack files and only those intervals become runs; everything else in the
    attack files stays undeclared (and is dropped by the builder)."""
    import glob
    os.makedirs(out_dir, exist_ok=True)
    stats = {"events": 0, "skipped_event_ids": 0, "bad_lines": 0, "runs": 0, "files": 0, "attack_files_skipped_too_long": 0, "benign_events_after_first_attack_cut": 0}
    scen = {"public_benign": _catalogue_entry("public_benign", "benign", "public_benign", None)}
    cap, streams, attack_start, benign = [], [], {}, {}
    atk = []
    for path in sorted(glob.glob(os.path.join(root, "data", "attack", "h*", "sysmon", "*.xml"))):
        host = path.replace("\\", "/").split("/")[-3]
        evs = _file_events(path, host, stats)
        if evs:
            stats["files"] += 1
            atk.append((host, os.path.basename(path)[:-4], evs))
            attack_start[host] = min(attack_start.get(host, 1e18), evs[0]["wall"])
    for path in sorted(glob.glob(os.path.join(root, "data", "benign", "h*", "sysmon", "*.xml"))):
        host = path.replace("\\", "/").split("/")[-3]
        stats["files"] += 1
        for e in _file_events(path, host, stats):
            benign.setdefault(host, {})[e["event_uuid"]] = e
    for host, d in sorted(benign.items()):
        days = {}
        for e in d.values():
            if e["wall"] >= attack_start.get(host, 1e18):
                stats["benign_events_after_first_attack_cut"] += 1
                continue
            days.setdefault(int(e["wall"] // 86400), []).append(e)
        for day, evs in sorted(days.items()):
            evs.sort(key=lambda e: (e["wall"], e["event_uuid"]))
            rid = "public_benign#%s#day%d" % (host, day)
            cap += [dict(kind="run_start", host=host, t=evs[0]["wall"], scenario_id="public_benign", run_id=rid, platform="windows", operator="public-dataset"),
                    dict(kind="run_end", host=host, t=evs[-1]["wall"], run_id=rid)]
            streams.append(iter([(e["wall"], e["event_uuid"], e) for e in evs]))
            stats["runs"] += 1
    for host, name, evs in atk:
        if attack_times is not None:
            iv = (attack_times.get(host) or {}).get(name.rsplit("-", 1)[-1])
            if not iv:
                stats["attack_files_without_documented_interval"] = stats.get("attack_files_without_documented_interval", 0) + 1
                continue
            t0, t1 = _t(iv[0]), _t(iv[1])
            evs = [e for e in evs if t0 <= e["wall"] <= t1]
            if not evs:
                continue
            span = (t0, t1)
        else:
            span = (evs[0]["wall"], evs[-1]["wall"])
            if (span[1] - span[0]) / 60.0 > max_attack_min:
                stats["attack_files_skipped_too_long"] += 1
                continue
        label = name.rsplit("-", 1)[-1]
        sid = "public_attack_atlas_" + label
        scen[sid] = _catalogue_entry(sid, "malicious", "atlas_" + label, None)
        rid = "%s#%s#%s" % (sid, host, name)
        cap += [dict(kind="run_start", host=host, t=span[0], scenario_id=sid, run_id=rid, platform="windows", operator="public-dataset"),
                dict(kind="run_end", host=host, t=span[1], run_id=rid)]
        streams.append(iter([(e["wall"], e["event_uuid"], e) for e in evs]))
        stats["runs"] += 1
    with open(os.path.join(out_dir, "events.jsonl"), "w", encoding="utf-8") as fh:
        for _, _, e in heapq.merge(*streams, key=lambda x: x[0]):
            fh.write(json.dumps(e, separators=(",", ":")) + "\n")
            stats["events"] += 1
    with open(os.path.join(out_dir, "capture.jsonl"), "w", encoding="utf-8") as fh:
        for r in sorted(cap, key=lambda r: (r["t"], r["kind"] != "run_end")):
            fh.write(json.dumps(r, separators=(",", ":")) + "\n")
    with open(os.path.join(out_dir, "catalogue.json"), "w", encoding="utf-8") as fh:
        json.dump({"catalogue_version": "public-atlasv2", "note": "ATLASv2: benign split per day; attack = one run per scenario file (<= %d min); attack files contain background activity" % max_attack_min,
                   "scenarios": sorted(scen.values(), key=lambda s: s["id"])}, fh, indent=1)
    return stats


def convert_security(r, host):
    """One filtered Windows Security record (4688 process create, 5156 allowed connection) -> a lab event dict, or None.
    Only OUTBOUND connections (Direction %%14593) become net_connect. Hex process ids (4688) are converted to integers."""
    k = r.get("id")
    t = _t(r.get("t"))
    base = {"wall": t, "ts": t, "machine_id": host}
    if k == 4688:
        exe = r.get("exe") or ""
        e = dict(base, type="process_exec", pid=_int(r.get("pid")), ppid=_int(r.get("ppid")), comm=_base(exe), path=exe, args=(r.get("cmd") or "")[:55])
    elif k == 5156:
        if r.get("dir") != "%%14593":
            return None
        exe = r.get("exe") or ""
        e = dict(base, type="net_connect", pid=_int(r.get("pid")), comm=_base(exe), file=r.get("dst") or "", daddr=r.get("dst") or "")
    else:
        return None
    e["event_uuid"] = hashlib.sha256(("%s|%s|%s" % (host, k, r.get("rec"))).encode()).hexdigest()[:24]
    return e


def _sec_events(path, host, stats):
    evs = []
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                e = convert_security(json.loads(line), host)
            except ValueError:
                stats["bad_lines"] += 1
                continue
            if e is None:
                stats["skipped_event_ids"] += 1
            else:
                evs.append((e, json.loads(line).get("rec")))
    evs.sort(key=lambda x: (x[0]["wall"], x[0]["event_uuid"]))
    return evs


def adapt_atlas_security(root, out_dir, cluster_gap_s=60.0, pad_s=15.0):
    """ATLASv2 Windows Security log, filtered to 4688/5156 (see runbook). Layout: <root>/{benign,attack}/{h1,h2}/msft-security/*.jsonl and attack/*/msft-security/groundtruth/<host>_<scn>.
    The dataset's ground truth lists the malicious EventRecordIDs. A malicious run is a cluster of those events (gap <= cluster_gap_s) padded by pad_s; every other
    moment of an attack file is left undeclared. Benign files are cumulative: merged per host, de-duplicated by record id, cut at the host's first attack event, one run per UTC day."""
    import glob
    os.makedirs(out_dir, exist_ok=True)
    stats = {"events": 0, "skipped_event_ids": 0, "bad_lines": 0, "runs": 0, "malicious_runs": 0, "ground_truth_events_found": 0, "ground_truth_records_not_in_filtered_log": 0}
    scen = {"public_benign": _catalogue_entry("public_benign", "benign", "public_benign", None)}
    cap, streams, first_attack, benign = [], [], {}, {}
    for gt in sorted(glob.glob(os.path.join(root, "attack", "h*", "msft-security", "groundtruth", "*"))):
        host, sc = os.path.basename(gt).split("_", 1)
        src = os.path.join(root, "attack", host, "msft-security", "msft-security-%s-%s.jsonl" % (host, sc))
        if not os.path.exists(src):
            continue
        recs = set(int(x) for x in open(gt).read().split() if x.strip().isdigit())
        evs = _sec_events(src, host, stats)
        mal = [e for e, rec in evs if rec in recs]
        stats["ground_truth_events_found"] += len(mal)
        stats["ground_truth_records_not_in_filtered_log"] += len(recs) - len(mal)
        if not mal:
            continue
        first_attack[host] = min(first_attack.get(host, 1e18), evs[0][0]["wall"])
        sid = "public_attack_atlas_" + sc
        scen[sid] = _catalogue_entry(sid, "malicious", "atlas_" + sc, None)
        clusters = [[mal[0]["wall"], mal[0]["wall"]]]
        for e in mal[1:]:
            if e["wall"] - clusters[-1][1] <= cluster_gap_s:
                clusters[-1][1] = e["wall"]
            else:
                clusters.append([e["wall"], e["wall"]])
        for i, (c0, c1) in enumerate(clusters):
            rid = "%s#%s#c%d" % (sid, host, i)
            cap += [dict(kind="run_start", host=host, t=c0, scenario_id=sid, run_id=rid, platform="windows", operator="public-dataset"),
                    dict(kind="run_end", host=host, t=c1 + pad_s, run_id=rid)]
            stats["runs"] += 1
            stats["malicious_runs"] += 1
        streams.append(iter([(e["wall"], e["event_uuid"], e) for e, _ in evs]))
    for path in sorted(glob.glob(os.path.join(root, "benign", "h*", "msft-security", "*.jsonl"))):
        host = path.replace("\\", "/").split("/")[-3]
        for e, rec in _sec_events(path, host, stats):
            benign.setdefault(host, {})[rec] = e
    for host, d in sorted(benign.items()):
        days = {}
        for e in d.values():
            if e["wall"] < first_attack.get(host, 1e18):
                days.setdefault(int(e["wall"] // 86400), []).append(e)
        for day, evs in sorted(days.items()):
            evs.sort(key=lambda e: (e["wall"], e["event_uuid"]))
            rid = "public_benign#%s#day%d" % (host, day)
            cap += [dict(kind="run_start", host=host, t=evs[0]["wall"], scenario_id="public_benign", run_id=rid, platform="windows", operator="public-dataset"),
                    dict(kind="run_end", host=host, t=evs[-1]["wall"], run_id=rid)]
            streams.append(iter([(e["wall"], e["event_uuid"], e) for e in evs]))
            stats["runs"] += 1
    with open(os.path.join(out_dir, "events.jsonl"), "w", encoding="utf-8") as fh:
        for _, _, e in heapq.merge(*streams, key=lambda x: x[0]):
            fh.write(json.dumps(e, separators=(",", ":")) + "\n")
            stats["events"] += 1
    with open(os.path.join(out_dir, "capture.jsonl"), "w", encoding="utf-8") as fh:
        for r in sorted(cap, key=lambda r: (r["t"], r["kind"] != "run_end")):
            fh.write(json.dumps(r, separators=(",", ":")) + "\n")
    with open(os.path.join(out_dir, "catalogue.json"), "w", encoding="utf-8") as fh:
        json.dump({"catalogue_version": "public-atlasv2-security", "note": "ATLASv2 Security log: malicious runs are clusters of the dataset's ground-truth events; benign = days 1-5 before the first attack",
                   "scenarios": sorted(scen.values(), key=lambda s: s["id"])}, fh, indent=1)
    return stats


def _events(path, host, stats):
    last = None
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                r = json.loads(line)
            except ValueError:
                stats["bad_lines"] += 1
                continue
            e = convert(r, host)
            if e is None:
                stats["skipped_event_ids"] += 1
                continue
            if last is not None and e["wall"] < last:
                raise AdapterError("%s line %d is out of time order: sort the file first (the pipeline streams in time order)" % (path, n))
            last = e["wall"]
            yield (e["wall"], e["event_uuid"], e)


def _catalogue_entry(sid, label, family, attack):
    return {"id": sid, "label": label, "family": family, "platforms": ["windows"], "attack": attack or None, "expected": "declared interval of a public dataset", "cleanup": "none"}


def adapt(sysmon_paths, intervals_path, out_dir, host=""):
    iv = json.load(open(intervals_path, encoding="utf-8"))
    if not isinstance(iv.get("hosts"), dict) or not iv["hosts"]:
        raise AdapterError("intervals.json needs a non-empty 'hosts' object")
    os.makedirs(out_dir, exist_ok=True)
    stats = {"events": 0, "skipped_event_ids": 0, "bad_lines": 0, "runs": 0}
    scen = {"public_benign": _catalogue_entry("public_benign", "benign", "public_benign", None)}
    cap = []
    for h, spec in sorted(iv["hosts"].items()):
        for i, (a, b) in enumerate(spec.get("benign") or []):
            a, b = _t(a), _t(b)
            cap += [dict(kind="run_start", host=h, t=a, scenario_id="public_benign", run_id="benign#%s#%d" % (h, i), platform="windows", operator="public-dataset"),
                    dict(kind="run_end", host=h, t=b, run_id="benign#%s#%d" % (h, i))]
        for i, at in enumerate(spec.get("attacks") or []):
            if not at.get("name") or not at.get("family"):
                raise AdapterError("every attack needs a name and a family")
            sid = "public_attack_" + "".join(c if c.isalnum() else "_" for c in at["name"])
            scen[sid] = _catalogue_entry(sid, "malicious", at["family"], at.get("attack"))
            cap += [dict(kind="run_start", host=h, t=_t(at["t0"]), scenario_id=sid, run_id="%s#%s#%d" % (sid, h, i), platform="windows", operator="public-dataset"),
                    dict(kind="run_end", host=h, t=_t(at["t1"]), run_id="%s#%s#%d" % (sid, h, i))]
            stats["runs"] += 1
        stats["runs"] += len(spec.get("benign") or [])
    streams = [_events(p, host, stats) for p in sysmon_paths]
    with open(os.path.join(out_dir, "events.jsonl"), "w", encoding="utf-8") as fh:
        for _, _, e in heapq.merge(*streams, key=lambda x: x[0]):
            fh.write(json.dumps(e, separators=(",", ":")) + "\n")
            stats["events"] += 1
    with open(os.path.join(out_dir, "capture.jsonl"), "w", encoding="utf-8") as fh:
        for r in sorted(cap, key=lambda r: (r["t"], r["kind"] != "run_end")):
            fh.write(json.dumps(r, separators=(",", ":")) + "\n")
    with open(os.path.join(out_dir, "catalogue.json"), "w", encoding="utf-8") as fh:
        json.dump({"catalogue_version": "public-1", "note": "scenarios declared from a public dataset's own documentation", "scenarios": sorted(scen.values(), key=lambda s: s["id"])}, fh, indent=1)
    return stats


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--sysmon", nargs="*", default=[]); ap.add_argument("--intervals", default=""); ap.add_argument("--out", required=True)
    ap.add_argument("--attack-times", default="", help="JSON of documented attack intervals (docs/intelligence/public/atlasv2_attack_times.json); with --atlas")
    ap.add_argument("--atlas-security", default="", help="folder with the filtered ATLASv2 Security-log files (benign/, attack/ with groundtruth/)")
    ap.add_argument("--atlas", default="", help="ATLASv2 root folder (the one that holds data/benign and data/attack); labels come from the file names")
    ap.add_argument("--host", default="", help="machine id to use for every event (default: the Computer field)")
    a = ap.parse_args(argv)
    try:
        if a.atlas_security:
            st = adapt_atlas_security(a.atlas_security, a.out)
        elif a.atlas:
            st = adapt_atlas(a.atlas, a.out, attack_times=(json.load(open(a.attack_times))["hosts"] if a.attack_times else None))
        elif a.sysmon and a.intervals:
            st = adapt(a.sysmon, a.intervals, a.out, a.host)
        else:
            sys.exit("refused: give --atlas ROOT, or --sysmon FILES with --intervals")
    except (AdapterError, OSError) as ex:
        sys.exit("refused: %s" % ex)
    print(json.dumps(st, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
