"""objstore_erase: SigV4 against the AWS documentation vector, XML paging, prefix safety, verification (stdlib only)."""
import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import objstore_erase as oe

NS = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'


def page(items, trunc=False, nk="", nv=""):
    xs = "".join("<%s><Key>%s</Key><VersionId>%s</VersionId></%s>" % ("DeleteMarker" if m else "Version", k, v, "DeleteMarker" if m else "Version")
                 for k, v, m in items)
    t = "<IsTruncated>true</IsTruncated><NextKeyMarker>%s</NextKeyMarker><NextVersionIdMarker>%s</NextVersionIdMarker>" % (nk, nv) if trunc else "<IsTruncated>false</IsTruncated>"
    return ("<ListVersionsResult %s>%s%s</ListVersionsResult>" % (NS, t, xs)).encode()


class Fake:
    def __init__(self, items, fail_delete=False):
        self.items, self.fail_delete, self.deleted = list(items), fail_delete, []
    def list_versions(self, bucket, prefix):
        return [dict(i) for i in self.items if i["key"].startswith(prefix)]
    def delete_version(self, bucket, key, vid):
        self.deleted.append((key, vid))
        if not self.fail_delete:
            self.items = [i for i in self.items if not (i["key"] == key and i["version_id"] == vid)]


def it(k, v="v1", marker=False): return {"key": k, "version_id": v, "marker": marker}


class T(unittest.TestCase):
    def test_sigv4_matches_the_aws_documentation_example(self):
        h = oe.sigv4("GET", "examplebucket.s3.amazonaws.com", "/test.txt", [], {"Range": "bytes=0-9"}, oe.EMPTY,
                     "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", "s3", "20130524T000000Z")
        self.assertTrue(h["authorization"].endswith("Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"), h["authorization"])

    def test_listing_follows_the_paging_markers_and_reads_markers_and_versions(self):
        calls = []
        s = oe.S3("http://x:1", "a", "b")
        pages = [(200, page([("t/a", "1", False)], True, "t/a", "1")), (200, page([("t/b", "2", True)]))]
        def req(method, path, query=(), headers=None):
            calls.append(dict(query)); return pages[len(calls) - 1]
        s._req = req
        out = s.list_versions("b", "t/")
        self.assertEqual([(i["key"], i["marker"]) for i in out], [("t/a", False), ("t/b", True)])
        self.assertEqual((calls[1].get("key-marker"), calls[1].get("version-id-marker")), ("t/a", "1"))

    def test_every_version_marker_and_manifest_under_the_tenant_goes_and_other_tenants_stay(self):
        f = Fake([it("a/x.parquet", "1"), it("a/x.parquet", "2"), it("a/x.parquet", "3", True), it("a/_manifests/m.json"), it("b/y.parquet")])
        r = oe.erase_tenant(f, "bkt", "a")
        self.assertEqual((r["status"], r["versions"], r["keys"]), ("done", 4, 2))
        self.assertEqual([i["key"] for i in f.items], ["b/y.parquet"])

    def test_a_prefix_cannot_match_a_longer_tenant_name(self):
        f = Fake([it("cust-1/x"), it("cust-10/x")])
        oe.erase_tenant(f, "bkt", "cust-1")
        self.assertEqual([i["key"] for i in f.items], ["cust-10/x"])

    def test_unsafe_ids_are_refused_before_any_request(self):
        for bad in ("", "_untenanted", "../x", "a/b", ".hidden", "a b", None):
            with self.assertRaises(ValueError):
                oe.erase_tenant(Fake([it("a/x")]), "bkt", bad)

    def test_dry_run_deletes_nothing(self):
        f = Fake([it("a/x")]); r = oe.erase_tenant(f, "bkt", "a", dry_run=True)
        self.assertEqual((r["status"], r["versions"], f.deleted), ("dry_run", 1, []))

    def test_a_delete_that_left_versions_behind_is_a_failure(self):
        r = oe.erase_tenant(Fake([it("a/x")], fail_delete=True), "bkt", "a")
        self.assertEqual(r["status"], "failed")

    def test_an_empty_tenant_is_done_with_zero(self):
        r = oe.erase_tenant(Fake([it("b/x")]), "bkt", "a")
        self.assertEqual((r["status"], r["versions"]), ("done", 0))


if __name__ == "__main__":
    unittest.main()
