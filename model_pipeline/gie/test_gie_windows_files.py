"""End to end on synthetic Windows data: a run made of renames and deletes (the shape of the ransomware-style simulation) is seen by the whole-machine
scorer once the v5 file features exist, and a Linux run with the same events is not given a signal it cannot have. Synthetic: not a measurement."""
import os
import tempfile
import unittest

import numpy as np

from model_pipeline.gie import family_eval as F
from model_pipeline.gie.test_gie_family_eval import write

T0 = 1_700_000_000
HOST = "w1"
ROOT = 777


def events(rng, start, buckets, attack_buckets=(), tag=0):
    ev, n = [], [tag * 10_000_000]

    def add(t, typ, comm, pid, ppid, **kw):
        n[0] += 1
        d = {"wall": t, "type": typ, "comm": comm, "pid": pid, "ppid": ppid, "machine_id": HOST, "event_uuid": "w%d" % n[0]}
        d.update(kw)
        ev.append(d)

    for b in range(buckets):
        base = start + b * F.WINDOW_S
        for k in range(int(rng.integers(3, 9))):
            add(base + k, "file_write", "office", 100, 1, file="C:\\Users\\a\\Documents\\d%d.docx" % k)
        add(base + 2, "net_connect", "agent", 500, 1, daddr="10.0.0.1")
        if b in attack_buckets:
            for k in range(150):
                add(base + 3 + k * 0.05, "file_rename", "tool", 900 + k % 3, ROOT, file="C:\\Users\\a\\Documents\\f%d.locked" % k)
                add(base + 3 + k * 0.05, "file_delete", "tool", 900 + k % 3, ROOT, file="C:\\Users\\a\\Documents\\f%d.tmp" % k)
    ev.sort(key=lambda e: e["wall"])
    return ev


class WindowsFiles(unittest.TestCase):
    def build(self, platform):
        d = tempfile.mkdtemp()
        tr, trc, ev, evc = (os.path.join(d, x) for x in ("tr", "trc", "ev", "evc"))
        write(tr, events(np.random.default_rng(1), T0, 160))
        write(trc, [{"kind": "baseline_start", "host": HOST, "platform": platform, "t": T0 - 1}, {"kind": "baseline_end", "host": HOST, "platform": platform, "t": T0 + 160 * 15 + 1}])
        E0 = T0 + 100000
        write(ev, events(np.random.default_rng(2), E0, 100, attack_buckets=(62, 64, 66), tag=1))
        write(evc, [{"kind": "baseline_start", "host": HOST, "platform": platform, "t": E0 - 1}, {"kind": "baseline_end", "host": HOST, "platform": platform, "t": E0 + 60 * 15 - 1},
                    {"kind": "run_start", "host": HOST, "platform": platform, "t": E0 + 60 * 15 + 0.5, "scenario_id": "sim_bulk_file_modify", "run_id": "r1", "pid": ROOT},
                    {"kind": "run_end", "host": HOST, "platform": platform, "t": E0 + 70 * 15 - 0.5, "scenario_id": "sim_bulk_file_modify", "run_id": "r1"},
                    {"kind": "baseline_start", "host": HOST, "platform": platform, "t": E0 + 80 * 15 + 0.5}, {"kind": "baseline_end", "host": HOST, "platform": platform, "t": E0 + 100 * 15 - 0.5}])
        st = F.train(tr, trc, HOST, platform)
        return F.evaluate(st, ev, evc, HOST, [50], platform)

    def test_windows_rename_delete_run_is_detected_by_the_host_scorer(self):
        b = self.build("windows")["budgets"]["50"]
        self.assertEqual(b["host"]["runs_detected"], 1)
        self.assertEqual(b["host"]["benign_false_alarms_per_day"], 0)

    def test_signal_check_names_the_new_features(self):
        r = self.build("windows")
        text = F.render(r)
        self.assertIn("file_rename_rate", text)
        self.assertEqual(r["signals"]["sim_bulk_file_modify"]["mapped_share"], 1.0)

    def test_linux_cannot_observe_them(self):
        b = self.build("linux")["budgets"]["50"]
        self.assertEqual(b["host"]["runs_detected"], 0)           # the events are not in the Linux contract: absence is not a detection


if __name__ == "__main__":
    unittest.main()
