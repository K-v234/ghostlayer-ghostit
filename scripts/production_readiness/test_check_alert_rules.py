import os, shutil, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import check_alert_rules as C


class T(unittest.TestCase):
    def test_real_rules_are_consistent(self):
        self.assertEqual(C.check(C.ROOT)[0], [])

    def test_missing_runbook_and_unscraped_job_are_errors(self):
        d = tempfile.mkdtemp()
        shutil.copytree(os.path.join(C.ROOT, "observability"), os.path.join(d, "observability"))
        p = os.path.join(d, "observability/alerts.yml")
        s = open(p).read().replace('job="ghostit-tempo"', 'job="nope"').replace("docs/runbooks/pipeline-health.md", "docs/runbooks/none.md", 1)
        open(p, "w").write(s)
        errs, _ = C.check(d)
        self.assertTrue(any("not scraped" in e for e in errs))
        self.assertTrue(any("runbook" in e for e in errs))


if __name__ == "__main__":
    unittest.main()
