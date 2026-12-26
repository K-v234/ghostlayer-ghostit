import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_rule_fixtures as c


class Rule(unittest.TestCase):
    def test_no_logic_change_passes(self):
        self.assertEqual(c.evaluate(["README.md", "gcrf/engine.py"], [])[0], 0)

    def test_rule_change_alone_fails(self):
        self.assertEqual(c.evaluate(["detection/rules.py"], ["fix rule"])[0], 1)
        self.assertEqual(c.evaluate(["detectors/dns_analyzer.py"], [])[0], 1)
        self.assertEqual(c.evaluate(["detection/behavioral/features.py"], [])[0], 1)

    def test_a_test_or_golden_file_satisfies_it(self):
        self.assertEqual(c.evaluate(["detection/rules.py", "detection/test_rules_conn.py"], [])[0], 0)
        self.assertEqual(c.evaluate(["detection/rules.py", "detection/golden/engine_corpus_v1.json"], [])[0], 0)
        self.assertEqual(c.evaluate(["detectors/ja4_fingerprinter.py", "tests/detector_tests.py"], [])[0], 0)

    def test_a_test_file_is_not_logic(self):
        self.assertEqual(c.evaluate(["detectors/test_mitre_t1003.py"], [])[0], 0)

    def test_waiver_needs_a_real_reason(self):
        self.assertEqual(c.evaluate(["detection/rules.py"], ["x\n\nNo-Fixture-Reason: comment only change"])[0], 0)
        self.assertEqual(c.evaluate(["detection/rules.py"], ["x\n\nNo-Fixture-Reason: n/a"])[0], 1)


if __name__ == "__main__":
    unittest.main()
