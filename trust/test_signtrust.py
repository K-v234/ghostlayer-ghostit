import json
import unittest

from trust.signtrust import bump_serial


class BumpSerial(unittest.TestCase):
    def test_no_serial_becomes_one_and_keeps_signers(self):
        o = json.loads(bump_serial(b'{"a":{"ed25519":"00"}}'))
        self.assertEqual((o["_serial"], o["a"]), (1, {"ed25519": "00"}))

    def test_serial_goes_up_by_one(self):
        self.assertEqual(json.loads(bump_serial(b'{"_serial":4,"a":{}}'))["_serial"], 5)

    def test_explicit_serial_must_be_higher(self):
        self.assertEqual(json.loads(bump_serial(b'{"_serial":4}', 10))["_serial"], 10)
        for n in (4, 3, 0):
            with self.assertRaises(ValueError):
                bump_serial(b'{"_serial":4}', n)

    def test_bad_input_refused(self):
        for raw in (b'[]', b'{"_serial":"x"}', b'{"_serial":-1}', b'{"_serial":true}'):
            with self.assertRaises(ValueError):
                bump_serial(raw)

    def test_serial_first_and_single(self):
        s = bump_serial(b'{"a":{},"_serial":2}').decode()
        self.assertEqual(s.count("_serial"), 1)
        self.assertTrue(s.lstrip().startswith('{\n  "_serial"'))


if __name__ == "__main__":
    unittest.main()
