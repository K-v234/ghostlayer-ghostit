"""GetTrust returns the published pair untouched. Run inside the control image:
   docker exec ghostit-control python -m unittest control.test_gettrust"""
import os
import tempfile
import unittest

from control import service


class Ctx:
    def abort(self, code, msg):
        raise RuntimeError("%s: %s" % (code.name, msg))


class GetTrust(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.p = os.path.join(self.d, "command_trust.json")
        os.environ["GHOST_CTL_TRUST_FILE"] = self.p
        self.s = service.Servicer()
        self.s._identity = lambda ctx: ("t", "e", None)

    def test_returns_both_files_exactly(self):
        open(self.p, "wb").write(b'{"_serial":3}')
        open(self.p + ".trust.sig", "wb").write(b'{"v":2}')
        r = self.s.GetTrust(None, Ctx())
        self.assertEqual((r.trust_file, r.signature), (b'{"_serial":3}', b'{"v":2}'))

    def test_missing_file_is_not_found(self):
        with self.assertRaisesRegex(RuntimeError, "NOT_FOUND"):
            self.s.GetTrust(None, Ctx())

    def test_oversized_file_is_refused(self):
        open(self.p, "wb").write(b"x" * (service.MAX_TRUST + 5))
        open(self.p + ".trust.sig", "wb").write(b"{}")
        with self.assertRaisesRegex(RuntimeError, "FAILED_PRECONDITION"):
            self.s.GetTrust(None, Ctx())


if __name__ == "__main__":
    unittest.main()
