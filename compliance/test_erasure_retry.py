"""Run: GHOST_PG_DSN=postgresql://.../ghostit_test PYTHONPATH=.:db python -m unittest compliance.test_erasure_retry
(importing erasure_api connects to PostgreSQL and migrates, so the database must be a *_test one)."""
import os
import psycopg
_dsn = os.environ.get("GHOST_PG_DSN", "")
if not psycopg.conninfo.conninfo_to_dict(_dsn).get("dbname", "").endswith("_test"):
    raise SystemExit("refusing to run: GHOST_PG_DSN must point at a database whose name ends in _test")
import io, unittest, urllib.error
from unittest import mock
from compliance.erasure_api import _Ch


def _resp(text):
    m = mock.MagicMock()
    m.__enter__.return_value.read.return_value = text.encode()
    return m


def _http(code):
    return urllib.error.HTTPError("http://ch/", code, "err", {}, io.BytesIO(b""))


class Retry(unittest.TestCase):
    def setUp(self):
        self.ch = _Ch("h", "8123", "u", "p", "db", 5)

    def test_transient_500_is_retried_then_succeeds(self):
        with mock.patch("urllib.request.urlopen", side_effect=[_http(500), _resp("7\n")]) as u, mock.patch("time.sleep") as s:
            self.assertEqual(self.ch.scalar("SELECT 7"), "7")
        self.assertEqual(u.call_count, 2)
        s.assert_called_once_with(1.0)

    def test_connection_refused_is_retried(self):
        with mock.patch("urllib.request.urlopen", side_effect=[urllib.error.URLError(ConnectionRefusedError()), _resp("1")]) as u, mock.patch("time.sleep"):
            self.assertEqual(self.ch.scalar("SELECT 1"), "1")
        self.assertEqual(u.call_count, 2)

    def test_gives_up_after_three_attempts(self):
        with mock.patch("urllib.request.urlopen", side_effect=[_http(503)] * 5) as u, mock.patch("time.sleep") as s:
            with self.assertRaises(urllib.error.HTTPError):
                self.ch.command("ALTER TABLE x DELETE WHERE 1")
        self.assertEqual(u.call_count, 3)
        self.assertEqual([c.args[0] for c in s.call_args_list], [1.0, 3.0])

    def test_client_errors_are_not_retried(self):
        with mock.patch("urllib.request.urlopen", side_effect=[_http(400)]) as u, mock.patch("time.sleep") as s:
            with self.assertRaises(urllib.error.HTTPError):
                self.ch.scalar("SELEKT")
        self.assertEqual(u.call_count, 1)
        s.assert_not_called()

    def test_timeouts_are_not_retried(self):
        with mock.patch("urllib.request.urlopen", side_effect=[urllib.error.URLError(TimeoutError())]) as u, mock.patch("time.sleep"):
            with self.assertRaises(urllib.error.URLError):
                self.ch.command("ALTER TABLE x DELETE WHERE 1")
        self.assertEqual(u.call_count, 1)


if __name__ == "__main__":
    unittest.main()
