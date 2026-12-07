"""archive_replicate: closure, tenant paths, idempotence, read-back verification, manifests (stdlib + a fake S3)."""
import os, shutil, sys, tempfile, time, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import archive_replicate as ar

NOW = time.time()


class FakeErr(Exception):
    def __init__(self, code):
        self.response = {"Error": {"Code": code}}


class Body:
    def __init__(self, b): self.b = b
    def iter_chunks(self, n): yield self.b


class FakeS3:
    def __init__(self, corrupt=False):
        self.store, self.uploads, self.corrupt = {}, 0, corrupt
    def head_object(self, Bucket, Key, **kw):
        if Key not in self.store: raise FakeErr("404")
        b, md = self.store[Key]
        return {"ContentLength": len(b), "Metadata": md}
    def upload_file(self, path, Bucket, Key, ExtraArgs=None):
        b = open(path, "rb").read()
        if self.corrupt: b = b[:-1] + b"X"
        self.store[Key] = (b, (ExtraArgs or {}).get("Metadata", {})); self.uploads += 1
    def get_object(self, Bucket, Key, **kw):
        b, _ = self.store[Key]
        return {"Body": Body(b), "ContentLength": len(b)}
    def put_object(self, Bucket, Key, Body, **kw):
        self.store[Key] = (Body, {})


def tenants(m):
    def f(path):
        t = m[os.path.basename(path)]
        if t == "MULTI": raise ValueError("file holds 2 tenants")
        return t, 5
    return f


class T(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.root, self.state = os.path.join(self.d, "p"), os.path.join(self.d, "s")
        self.rel = "2026/12/01/16"
        os.makedirs(os.path.join(self.root, self.rel))
    def tearDown(self): shutil.rmtree(self.d)
    def put(self, name, data=b"abc", age=10000, rel=None):
        p = os.path.join(self.root, rel or self.rel, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        open(p, "wb").write(data); os.utime(p, (NOW - age, NOW - age))
    def rep(self, s3, m, dry=False):
        return ar.Replicator(s3, "b", b"k" * 32, self.root, self.state, inspect=tenants(m), dry=dry, workers=2, now=lambda: NOW)

    def test_uploads_verifies_writes_manifest_and_marker_then_skips_the_folder(self):
        self.put("a.parquet"); s3 = FakeS3()
        r = self.rep(s3, {"a.parquet": "t1"})
        out = r.run()
        self.assertEqual((out[0]["uploaded"], out[0]["error_count"]), (1, 0))
        self.assertIn("t1/2026/12/01/16/a.parquet", s3.store)
        self.assertIn("t1/_manifests/2026/12/01/16.json", s3.store)
        self.assertTrue(os.path.exists(r.marker(self.rel)))
        self.assertEqual(r.run(), [])

    def test_identical_object_is_not_uploaded_again(self):
        self.put("a.parquet"); s3 = FakeS3()
        self.rep(s3, {"a.parquet": "t1"}).run()
        os.remove(os.path.join(self.state, self.rel + ".json"))
        before = s3.uploads
        out = self.rep(s3, {"a.parquet": "t1"}).run()
        self.assertEqual((s3.uploads, out[0]["present"]), (before, 1))

    def test_read_back_mismatch_is_an_error_and_nothing_is_marked(self):
        self.put("a.parquet"); s3 = FakeS3(corrupt=True)
        r = self.rep(s3, {"a.parquet": "t1"})
        out = r.run()
        self.assertEqual(out[0]["error_count"], 1)
        self.assertFalse(os.path.exists(r.marker(self.rel)))
        self.assertNotIn("t1/_manifests/2026/12/01/16.json", s3.store)

    def test_file_with_two_tenants_is_refused(self):
        self.put("a.parquet"); self.put("b.parquet"); s3 = FakeS3()
        r = self.rep(s3, {"a.parquet": "t1", "b.parquet": "MULTI"})
        out = r.run()
        self.assertEqual(out[0]["error_count"], 1)
        self.assertFalse(os.path.exists(r.marker(self.rel)))

    def test_unsafe_tenant_name_is_refused(self):
        self.put("a.parquet"); out = self.rep(FakeS3(), {"a.parquet": "../x"}).run()
        self.assertEqual(out[0]["error_count"], 1)

    def test_recent_or_tmp_folders_are_left_alone(self):
        self.put("a.parquet", age=60)
        self.assertEqual(self.rep(FakeS3(), {"a.parquet": "t1"}).run(), [])
        os.utime(os.path.join(self.root, self.rel, "a.parquet"), (NOW - 10000, NOW - 10000))
        self.put("b.parquet.tmp")
        self.assertEqual(self.rep(FakeS3(), {"a.parquet": "t1"}).run(), [])

    def test_dry_run_uploads_nothing_and_marks_nothing(self):
        self.put("a.parquet"); s3 = FakeS3()
        r = self.rep(s3, {"a.parquet": "t1"}, dry=True)
        out = r.run()
        self.assertEqual((s3.uploads, out[0]["would_upload"], os.path.exists(self.state)), (0, 1, False))

    def test_folder_discovery_ignores_hidden_state_and_finds_alerts(self):
        self.put("x.parquet", rel="alerts/2026/12/01/09")
        os.makedirs(os.path.join(self.root, ".replicated", "2026", "12", "01", "16"))
        self.assertEqual(ar.hour_folders(self.root), ["2026/12/01/16", "alerts/2026/12/01/09"])

    def test_two_tenants_in_one_folder_get_separate_paths_and_manifests(self):
        self.put("a.parquet"); self.put("b.parquet"); s3 = FakeS3()
        self.rep(s3, {"a.parquet": "t1", "b.parquet": "t2"}).run()
        for k in ("t1/2026/12/01/16/a.parquet", "t2/2026/12/01/16/b.parquet",
                  "t1/_manifests/2026/12/01/16.json", "t2/_manifests/2026/12/01/16.json"):
            self.assertIn(k, s3.store)
        self.assertNotIn("t1/2026/12/01/16/b.parquet", s3.store)


if __name__ == "__main__":
    unittest.main()
