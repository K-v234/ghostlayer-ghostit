"""Phase 1.1 regression tests: C15 returns the window-flush alert; CADE reference window is 14 days of 15-second windows.
  python -m unittest detection.test_phase1_fixes -v        (from the repo root)"""
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from detection.behavioral.cade import CADEDriftDetector                          # noqa: E402
from detection.ransomware.ema_detector import RansomwareEMADetector             # noqa: E402


class Phase1Fixes(unittest.TestCase):
    def test_c15_process_event_returns_flush_alert(self):
        d = RansomwareEMADetector()
        sentinel = object()
        d._maybe_flush_window = lambda: sentinel
        self.assertIs(d.process_event({}), sentinel)

    def test_c15_process_event_returns_none_when_no_flush_alert(self):
        d = RansomwareEMADetector()
        d._maybe_flush_window = lambda: None
        self.assertIsNone(d.process_event({}))

    def test_cade_reference_window_is_fourteen_days(self):
        self.assertEqual(CADEDriftDetector.REFERENCE_WINDOWS, 14 * 24 * 60 * 60 // 15)
        self.assertEqual(CADEDriftDetector.REFERENCE_WINDOWS, 80640)


if __name__ == "__main__":
    unittest.main()
