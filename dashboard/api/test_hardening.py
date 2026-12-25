import unittest
import hardening as h


class Cors(unittest.TestCase):
    def test_unset_means_none(self):
        self.assertEqual(h.cors_origins(None), ([], None))
        self.assertEqual(h.cors_origins("  , "), ([], None))

    def test_list_and_star(self):
        self.assertEqual(h.cors_origins("https://a.example, https://b.example"), (["https://a.example", "https://b.example"], None))
        o, w = h.cors_origins("*")
        self.assertEqual(o, ["*"])
        self.assertTrue(w)


class Limiter(unittest.TestCase):
    def setUp(self):
        self.t = [1000.0]
        self.l = h.LoginLimiter(max_fail=3, window=60, max_keys=5, clock=lambda: self.t[0])

    def test_blocks_after_limit_and_recovers(self):
        for _ in range(3):
            self.assertEqual(self.l.retry_after("1.1.1.1"), 0)
            self.l.failure("1.1.1.1")
        self.assertGreater(self.l.retry_after("1.1.1.1"), 0)
        self.assertEqual(self.l.retry_after("2.2.2.2"), 0)           # other clients unaffected
        self.t[0] += 61
        self.assertEqual(self.l.retry_after("1.1.1.1"), 0)

    def test_success_clears(self):
        for _ in range(3):
            self.l.failure("a")
        self.l.success("a")
        self.assertEqual(self.l.retry_after("a"), 0)

    def test_memory_is_bounded(self):
        for i in range(50):
            self.l.failure("k%d" % i)
        self.assertLessEqual(len(self.l._fails), 5)


class Cursor(unittest.TestCase):
    def test_roundtrip(self):
        self.assertEqual(h.decode_cursor(h.encode_cursor(1766600000, 42)), (1766600000, 42))

    def test_rejects_injection(self):
        for bad in ["", "1", "1.", ".1", "1.2; DROP TABLE x", "-1.2", "1.2.3", "a.b", "1" * 13 + ".1"]:
            with self.assertRaises(ValueError):
                h.decode_cursor(bad)

    def test_condition(self):
        self.assertEqual(h.cursor_condition(None), "")
        c = h.cursor_condition("100.7")
        self.assertIn("received_at < 100", c)
        self.assertIn("id < 7", c)
        with self.assertRaises(ValueError):
            h.cursor_condition("x")


if __name__ == "__main__":
    unittest.main()
