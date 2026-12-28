"""How many events per second can the behavioural engine (and the shadow tap) process on ONE core? Synthetic events only, in this process, no network.
Numbers are for the machine that runs this script: they say where time goes and how much the tap adds, not what a customer endpoint will see.
Usage: cd <repo> && GHOST_INTERNAL_SECRET=x PYTHONPATH=detection python3 scripts/analysis/engine_throughput.py [events=200000] [--profile]"""
import cProfile, json, os, pstats, random, sys, tempfile, time

sys.path.insert(0, "detection/behavioral"); sys.path.insert(0, "detection")
import features_v2 as F
from behavioral.engine import BehavioralAIEngine


def events(n, machines=3, entities=60):
    r = random.Random(1)
    kinds = ["exec", "connect", "open", "connect", "connect", "setuid"]
    for i in range(n):
        k = r.choice(kinds)
        yield {"type": k, "comm": "p%d" % (i % entities), "machine_id": "m%d" % (i % machines), "customer_id": "t", "pid": 1000 + i % 5000, "ppid": 1,
               "ts": time.time(), "agent_id": "a%d" % (i % machines), "file": "/tmp/f%d.txt" % (i % 300), "daddr": "10.0.%d.%d" % (i % 20, i % 250),
               "coalesced": r.choice([None, None, 3, 40]), "event_uuid": "u%d" % i}


def run(n, tap_on, profile=False):
    d = tempfile.mkdtemp()
    nn = len(F.NAMES_V4)
    json.dump({"kind": "ghost.shadow_candidate.v1", "platform": "linux", "schema": "ghost.behaviour.v4", "med": [0.0] * nn, "scale": [1.0] * nn,
               "usable": [True] * nn, "ref": [1.0] * nn, "threshold": 2.0, "model_id": "fcz-t"}, open(d + "/m.json", "w"))
    open(d + "/platforms", "w").write("m0=linux,m1=linux,m2=linux")
    if tap_on:
        open(d + "/ENABLED", "w").write("")
    os.environ["GHOST_SHADOW_DIR"] = d
    e = BehavioralAIEngine(window_sec=float(os.environ.get("TP_WINDOW", "15")))
    e._forward = lambda a: None
    evs = list(events(n))
    pr = cProfile.Profile() if profile else None
    t0 = time.perf_counter()
    if pr: pr.enable()
    for ev in evs:
        e.process_event(ev)
    if pr: pr.disable()
    dt = time.perf_counter() - t0
    return n / dt, pr


if __name__ == "__main__":
    n = int(next((a for a in sys.argv[1:] if a.isdigit()), "200000"))
    base, _ = run(n, False)
    tap, _ = run(n, True)
    print("events: %d   engine alone: %.0f events/s   with shadow tap: %.0f events/s   tap cost: %.0f%%" % (n, base, tap, (1 - tap / base) * 100))
    if "--profile" in sys.argv:
        _, pr = run(min(n, 50000), False, True)
        pstats.Stats(pr).sort_stats("cumulative").print_stats(12)
