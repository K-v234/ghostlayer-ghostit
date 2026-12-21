"""Regression tests for the audit-3 fixes (DoH port, DNS decay, identity exec type, PSI input)."""
import os, sys, time, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class T(unittest.TestCase):
    def test_doh_plain_dns_not_flagged(self):
        from doh_analyzer import DoHBehavioralAnalyzer, NetworkFlow
        a = DoHBehavioralAnalyzer()
        for _ in range(50):
            self.assertIsNone(a.analyze(NetworkFlow("10.0.0.1", "8.8.8.8", 53)))
        r = None
        for _ in range(50):
            r = r or a.analyze(NetworkFlow("10.0.0.1", "8.8.8.8", 443))
        self.assertIsNotNone(r)

    def test_dns_counter_window(self):
        import dns_analyzer
        a = dns_analyzer.DNSAnalyzer()
        for _ in range(25):
            a.analyze_query("www.example-host.org")
        a._query_counts["example-host.org"] = (time.time() - 120, 999)
        self.assertIsNone(a.analyze_query("www.example-host.org"))

    def test_identity_accepts_exec(self):
        from identity_detector import IdentityDetector
        d = IdentityDetector()
        import identity_detector as m
        comm = sorted(m.PTH_SUSPICIOUS_COMMS)[0]
        self.assertIsNotNone(d.check_pass_the_hash({"uid": 5, "comm": comm, "type": "exec"}))

    def test_psi_rejects_dict(self):
        import importlib.util
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "detection", "behavioral", "cross_entity.py")
        spec = importlib.util.spec_from_file_location("cross_entity_t", path)
        mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        PSIDriftDetector = mod.PSIDriftDetector
        p = PSIDriftDetector(n_features=3)
        p.add_sample({"a": 1, "b": 2, "c": 3})
        p.add_sample([1.0, 2.0, 3.0])
        self.assertEqual(len(p._current[0]), 1)


if __name__ == "__main__":
    unittest.main()
