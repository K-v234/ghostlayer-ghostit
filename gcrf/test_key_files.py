"""GCRF starts without its command keys (after a reboot the keys are gone) and only acts once complete, readable key files exist."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "db"))
from gcrf.executor import CommandChannel  # noqa: E402


class KeyFiles(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.k, self.q = os.path.join(self.d, "command2.key"), os.path.join(self.d, "command2.key.mldsa")
        self._old = {n: os.environ.get(n) for n in ("GCRF_COMMAND_KEY_FILE", "GCRF_COMMAND_MLDSA_KEY_FILE")}
        os.environ["GCRF_COMMAND_KEY_FILE"], os.environ["GCRF_COMMAND_MLDSA_KEY_FILE"] = self.k, self.q

    def tearDown(self):
        for n, v in self._old.items():
            os.environ.pop(n, None) if v is None else os.environ.__setitem__(n, v)

    def w(self, p, text):
        with open(p, "w") as f:
            f.write(text)

    def test_missing_files_mean_no_channel(self):
        self.assertIsNone(CommandChannel.from_env())

    def test_a_directory_where_the_key_will_appear_means_no_channel(self):
        os.mkdir(self.k)                       # Docker creates this when a bind source is missing at boot
        os.mkdir(self.q)
        self.assertIsNone(CommandChannel.from_env())

    def test_empty_files_mean_no_channel(self):
        self.w(self.k, "\n"); self.w(self.q, "")
        self.assertIsNone(CommandChannel.from_env())

    def test_hybrid_without_the_second_key_never_acts(self):
        self.w(self.k, "ab" * 32)
        self.assertIsNone(CommandChannel.from_env())

    def test_both_keys_give_a_channel(self):
        self.w(self.k, "ab" * 32); self.w(self.q, "cd" * 8)
        self.assertIsNotNone(CommandChannel.from_env())


if __name__ == "__main__":
    unittest.main()
