"""WI-PR-01"""
import os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import yaml
import check_data_catalog as C

E = {"purpose": "x", "tenant_key": "tenant_id", "sensitivity": "S1", "retention": "r", "erasure": "e"}


class T(unittest.TestCase):
    def repo(self, sql):
        d = tempfile.mkdtemp()
        os.makedirs(os.path.join(d, "db/migrations"))
        open(os.path.join(d, "db/migrations/0001.sql"), "w").write(sql)
        return d

    def test_the_real_catalog_matches_the_code(self):
        cat = yaml.safe_load(open(os.path.join(C.ROOT, "docs/production_readiness/data_catalog.yml")))
        self.assertEqual(C.check(C.ROOT, cat), [])

    def test_an_uncatalogued_table_is_reported(self):
        d = self.repo("CREATE TABLE secret_new (\n id int,\n tenant_id text\n);\n")
        errs = C.check(d, {"stores": {"postgres": {}}})
        self.assertTrue(any("secret_new" in e for e in errs))

    def test_a_tenant_key_that_is_not_a_column_is_reported(self):
        d = self.repo("CREATE TABLE a (\n id int\n);\n")
        errs = C.check(d, {"stores": {"postgres": {"a": E}}})
        self.assertTrue(any("not a column" in e for e in errs))

    def test_none_needs_a_note_and_cannot_hide_a_tenant_column(self):
        d = self.repo("CREATE TABLE a (\n id int,\n tenant_id text\n);\n")
        e = dict(E, tenant_key="none")
        errs = C.check(d, {"stores": {"postgres": {"a": e}}})
        self.assertTrue(any("needs a tenant_note" in x for x in errs))
        self.assertTrue(any("says none" in x for x in errs))

    def test_a_stale_catalog_entry_is_reported(self):
        d = self.repo("CREATE TABLE a (\n id int,\n tenant_id text\n);\n")
        errs = C.check(d, {"stores": {"postgres": {"a": E, "gone": E}}})
        self.assertTrue(any("gone" in x for x in errs))


if __name__ == "__main__":
    unittest.main()
