import os
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import alert_log


def lines(path):
    with open(path) as f:
        return f.read().splitlines()


class AlertLog(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.p = os.path.join(self.d, "a.jsonl")

    def tearDown(self):
        for n in os.listdir(self.d):
            fp = os.path.join(self.d, n)
            os.rmdir(fp) if os.path.isdir(fp) else os.remove(fp)
        os.rmdir(self.d)

    def rotated(self):
        return sorted(n for n in os.listdir(self.d) if n.startswith("a.jsonl."))

    def test_under_the_limit_nothing_rotates(self):
        for i in range(5):
            alert_log.append(self.p, "line%d" % i, max_bytes=1000, keep=3)
        self.assertEqual(lines(self.p), ["line%d" % i for i in range(5)])
        self.assertEqual(self.rotated(), [])

    def test_rotation_loses_no_line_when_enough_files_are_kept(self):
        for i in range(60):
            alert_log.append(self.p, "record-%03d" % i, max_bytes=100, keep=50)
        got = []
        for n in sorted(self.rotated(), key=lambda n: int(n.rsplit(".", 1)[1]), reverse=True):
            got += lines(os.path.join(self.d, n))
        got += lines(self.p)
        self.assertEqual(got, ["record-%03d" % i for i in range(60)])

    def test_only_keep_files_are_retained_and_the_newest_line_is_current(self):
        for i in range(100):
            alert_log.append(self.p, "record-%03d" % i, max_bytes=60, keep=3)
        self.assertEqual(self.rotated(), ["a.jsonl.1", "a.jsonl.2", "a.jsonl.3"])
        self.assertEqual(lines(self.p)[-1], "record-099")
        self.assertLess(lines(self.p + ".1")[-1], lines(self.p)[0])

    def test_a_failed_rotation_does_not_lose_the_new_line(self):
        os.mkdir(self.p + ".1")  # with keep=1 the rename onto a directory fails
        for i in range(10):
            alert_log.append(self.p, "record-%d" % i, max_bytes=30, keep=1)
        self.assertEqual(lines(self.p)[-1], "record-9")
        self.assertEqual(len(lines(self.p)), 10)

    def test_a_missing_directory_raises_oserror_for_the_caller(self):
        with self.assertRaises(OSError):
            alert_log.append(os.path.join(self.d, "nope", "a.jsonl"), "x")

    def test_threads_do_not_lose_or_duplicate_lines(self):
        def w(k):
            for i in range(50):
                alert_log.append(self.p, "t%d-%03d" % (k, i), max_bytes=200, keep=500)
        ts = [threading.Thread(target=w, args=(k,)) for k in range(8)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        got = []
        for n in os.listdir(self.d):
            got += lines(os.path.join(self.d, n))
        self.assertEqual((len(got), len(set(got))), (400, 400))

    def test_server_uses_the_rotating_writer(self):
        src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "server.py")).read()
        self.assertIn("alert_log.append(ALERT_LOG,", src)
        self.assertNotIn('open(ALERT_LOG, "a")', src)


if __name__ == "__main__":
    unittest.main()
