"""v6 features: Windows injection, persistence and token-elevation counts. Unobserved (not 0.0) until a source is shown to be delivered.
Run: cd detection/behavioral && GHOST_INTERNAL_SECRET=x PYTHONPATH=../.. python3 -m unittest test_features_v6"""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import features_v2 as V

T0 = 1_800_000_000


def window(cls, platform, events):
    w = cls("h", platform, window_start=T0, window_sec=60)
    for e in events:
        w.add_event(dict(e, ts=e.get("ts", T0 + 1)))
    return w.compute()


EVS = [{"type": "thread_inject"}, {"type": "memory_exec", "coalesced": 3}, {"type": "service_install"}, {"type": "scheduled_task"}, {"type": "token_elevate"}, {"type": "token_elevate"}]


class V6(unittest.TestCase):
    def setUp(self):
        self._saved = V.PLATFORM_SOURCES_V6
        self.addCleanup(lambda: setattr(V, "PLATFORM_SOURCES_V6", self._saved))

    def test_names_extend_v5_and_default_is_unobserved_everywhere(self):
        self.assertEqual(V.NAMES_V6[:len(V.NAMES_V5)], V.NAMES_V5)
        for plat in ("windows", "linux", "unknown"):
            v, o, _ = window(V.WindowV6, plat, EVS)
            for n in ("inject_ct", "persistence_ct", "token_elevate_ct"):
                self.assertEqual((v[n], o[n]), (0.0, False), (plat, n))

    def test_v5_values_are_unchanged_by_v6(self):
        ev = [{"type": "file_rename", "file": "C:\\a\\b.locked"}, {"type": "net_connect", "daddr": "10.0.0.1", "dport": 80}]
        v5, o5, _ = window(V.WindowV5, "windows", ev)
        v6, o6, _ = window(V.WindowV6, "windows", ev)
        for n in V.NAMES_V5:
            self.assertEqual((v5[n], o5[n]), (v6[n], o6[n]), n)

    def test_counts_when_the_source_has_been_shown_to_be_delivered(self):
        V.PLATFORM_SOURCES_V6 = {"windows": {"inject", "persist", "elevate"}}
        v, o, _ = window(V.WindowV6, "windows", EVS)
        self.assertEqual((v["inject_ct"], v["persistence_ct"], v["token_elevate_ct"]), (4.0, 2.0, 2.0))      # memory_exec coalesced 3 + thread_inject 1
        self.assertTrue(o["inject_ct"] and o["persistence_ct"] and o["token_elevate_ct"])
        v, o, _ = window(V.WindowV6, "linux", EVS)
        self.assertFalse(o["inject_ct"])                   # a Linux window never claims Windows sources

    def test_only_the_proven_sources_are_observed(self):
        V.PLATFORM_SOURCES_V6 = {"windows": {"inject"}}
        v, o, _ = window(V.WindowV6, "windows", EVS)
        self.assertEqual((o["inject_ct"], o["persistence_ct"], o["token_elevate_ct"]), (True, False, False))
        self.assertEqual((v["persistence_ct"], v["token_elevate_ct"]), (0.0, 0.0))

    def test_a_window_that_lost_events_cannot_vouch_for_a_count(self):
        V.PLATFORM_SOURCES_V6 = {"windows": {"inject", "persist", "elevate"}}
        _, o, _ = window(V.WindowV6, "windows", EVS + [{"type": "telemetry_loss"}])
        self.assertFalse(o["inject_ct"] or o["persistence_ct"] or o["token_elevate_ct"])


if __name__ == "__main__":
    unittest.main()
