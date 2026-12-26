"""GIE-03: scenario-driven SYNTHETIC window generator and dataset builder.

This produces windows from the scenario catalogue (scenarios_v1.json) through the real v2 extractor, with a fixed seed. Every row is sample_kind
'synthetic' with provenance 'synthetic': it tests the mechanics of splits, metrics and manifests. It cannot show detection quality. A real lab capture
(actual agents in an isolated VM running the same scenario ids) is a separate dataset with source_kind 'observed_lab'; it is BLOCKED until the owner runs it."""
from __future__ import annotations

import importlib.util
import json
import os
import sys

import numpy as np

from . import dataset as D

HERE = os.path.dirname(os.path.abspath(__file__))
BEH = os.path.join(D.ROOT, "detection", "behavioral")


def _v2():
    if "ghost_features_v2_lab" in sys.modules:
        return sys.modules["ghost_features_v2_lab"]
    spec = importlib.util.spec_from_file_location("ghost_features_v2_lab", os.path.join(BEH, "features_v2.py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


V2 = _v2()
EXTS = [".docx", ".xlsx", ".pdf", ".sql", ".py", ".jpg", ".key"]
LIN_LOLBINS = ["/usr/bin/python3", "/bin/bash", "/usr/bin/curl"]
WIN_LOLBINS = ["C:/Windows/System32/cmd.exe", "C:/Windows/System32/powershell.exe"]


def catalogue():
    with open(os.path.join(HERE, "scenarios_v1.json"), encoding="utf-8") as fh:
        return json.load(fh)


def _n(rs, p):
    return max(0, int(round(rs.normal(p[0], p[1]))))


def make_window(sc, platform, rs, ts, host):
    p = sc["params"]
    w = V2.WindowV2(host, platform, window_start=ts)
    lol = WIN_LOLBINS if platform == "windows" else LIN_LOLBINS
    for i in range(_n(rs, p["exec"])):
        path = lol[rs.randint(len(lol))] if rs.random_sample() < p["lolbin_frac"] else ("C:/Program Files/app/tool%d.exe" % rs.randint(5) if platform == "windows" else "/usr/bin/tool%d" % rs.randint(5))
        e = {"type": "process_exec" if platform == "windows" else "exec", "pid": 1000 + rs.randint(500), "ppid": 100 + rs.randint(20), "path": path,
             "comm": os.path.basename(path), "ts": ts}
        w.add_event(e)
    for _ in range(int(p.get("shadow", 0))):
        w.add_event({"type": "process_exec" if platform == "windows" else "exec", "pid": 3000, "ppid": 1000, "comm": "vssadmin.exe", "args": "delete shadows /all /quiet", "ts": ts})
    for i in range(_n(rs, p["connect"])):
        e = {"type": "net_connect" if platform == "windows" else "connect", "pid": 1000, "daddr": "198.51.100.%d" % (1 + rs.randint(8 if sc["family"] != "c2" else 2)), "ts": ts}
        if "bytes_out" in p:
            e["bytes_out"] = max(0, int(rs.normal(*p["bytes_out"])))
        w.add_event(e)
    for i in range(_n(rs, p["write"])):
        ext = EXTS[rs.randint(len(EXTS))] if p["write_ext"] == "mixed" else p["write_ext"]
        path = "/data/f%d%s" % (rs.randint(1000), ext)
        ent = float(min(8.0, max(0.0, rs.normal(*p["entropy"]))))
        e = {"type": "file_write", "pid": 1000, "path": path, "entropy": ent, "ts": ts} if platform == "windows" else {"type": "open", "pid": 1000, "path": path, "flags": 1, "ts": ts}
        w.add_event(e)
    if platform == "linux":
        for _ in range(_n(rs, p["auth_failure"]) if "auth_failure" in p else 0):
            w.add_event({"type": "auth_failure", "comm": "sshd", "ts": ts})
        for _ in range(_n(rs, p["priv"]) if "priv" in p else 0):
            w.add_event({"type": "setuid", "pid": 1000, "ts": ts})
    return w


def build_rows(seed=7, windows_per_run=40, runs_per_scenario=5, hosts_per_platform=3):
    """Deterministic. Each (scenario, run) is one host's contiguous sequence of windows 15 s apart."""
    rs = np.random.RandomState(seed)
    rows = []
    t = 1790000000.0
    for sc in catalogue()["scenarios"]:
        for plat in sc["platforms"]:
            for run in range(runs_per_scenario):
                host = "lab-%s-%d" % (plat, (run % hosts_per_platform) + 1)
                run_id = "%s#%d" % (sc["id"], run)
                for k in range(windows_per_run):
                    ts = t + k * 15.0
                    w = make_window(sc, plat, rs, ts, host)
                    v, o, q = w.compute()
                    rec = D.FR.import_record(D.FR.writer_record_v2(v, o, ts, "synthetic", q, machine_id=host, platform=plat, entity=run_id))
                    prov = {"kind": "synthetic", "reviewer": None, "evidence": "scenario %s run %d seed %d" % (sc["id"], run, seed), "ts": None, "confidence": None}
                    rows.append(D.Row(rec, sc["label"], prov, host, run_id, sc["family"], sc["attack"] or ""))
                t += windows_per_run * 15.0 + 600.0
    return rows


def build_dataset(out_dir, seed=7, **kw):
    rows = build_rows(seed, **kw)
    return D.write_dataset(
        out_dir, rows, dataset_id="gie-lab-synthetic", version="1", source_kind="synthetic", source="model_pipeline/gie/lab.py + scenarios_v1.json",
        license="repository (generated; no third-party data)", schema_id="ghost.behaviour.v2", seed=seed,
        transformations=["scenario params -> events (seeded numpy RandomState) -> WindowV2.compute -> writer_record_v2"],
        limitations=["SYNTHETIC: tests pipeline mechanics only, says nothing about detection quality or generalisation",
                     "separations between scenarios are set by the generator parameters, so any metric here is an artefact of those parameters",
                     "no real agent was involved"])
