import os
import tempfile
import unittest

from decoy_identity import BANNERS, SCHEDULE, DecoyIdentity


def _new(d=None, **kw):
    d = d or tempfile.mkdtemp()
    return DecoyIdentity(os.path.join(d, "mtd.json"), **kw), d


class Identity(unittest.TestCase):
    def test_schedule_is_inside_the_window_and_secret_dependent(self):
        a, _ = _new(); b, _ = _new()
        for asset, (lo, hi) in SCHEDULE.items():
            self.assertTrue(lo <= a.due_after(asset) < hi)
        self.assertNotEqual((a.due_after("hostname"), a.due_after("service_banner")), (b.due_after("hostname"), b.due_after("service_banner")))

    def test_state_and_secret_survive_a_restart(self):
        a, d = _new()
        first = (a.banner(), a.hostname(), a.due_after("hostname"))
        b = DecoyIdentity(os.path.join(d, "mtd.json"))
        self.assertEqual(first, (b.banner(), b.hostname(), b.due_after("hostname")))
        self.assertEqual(os.stat(os.path.join(d, "mtd.json.secret")).st_mode & 0o777, 0o600)

    def test_nothing_rotates_early_everything_rotates_when_due(self):
        a, _ = _new(now=1000.0)
        self.assertEqual(a.check(now=1000.0 + 3600), [])
        out = a.check(now=1000.0 + 49 * 3600)
        self.assertEqual({o[0] for o in out}, set(SCHEDULE))
        for asset, old, new in out:
            self.assertNotEqual(old, new)

    def test_banner_never_repeats_and_is_from_the_list(self):
        a, _ = _new()
        for _ in range(30):
            old, new = a.rotate("service_banner")
            self.assertNotEqual(old, new); self.assertIn(new, BANNERS)

    def test_another_process_sees_the_rotation_and_callbacks_fire(self):
        a, d = _new(); seen = []
        a.on_rotation(lambda *x: seen.append(x))
        view = DecoyIdentity(os.path.join(d, "mtd.json"))
        old = view.banner()
        _, new = a.rotate("service_banner")
        self.assertEqual(view.banner(), new); self.assertNotEqual(old, new); self.assertEqual(len(seen), 1)

    def test_divisor_shortens_the_schedule_for_drills(self):
        a, _ = _new(divisor=3600)
        self.assertLess(a.due_after("hostname"), 24)

    def test_unwritable_state_directory_still_works_in_memory(self):
        a = DecoyIdentity("/proc/nope/mtd.json")
        self.assertTrue(a.banner()); a.rotate("hostname")


if __name__ == "__main__":
    unittest.main()
