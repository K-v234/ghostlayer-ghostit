import os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import exporter as x


def run(files, directory=True):
    d = tempfile.mkdtemp()
    x.TEXTFILE_DIR = d if directory else d + "-missing"
    for n, c in files.items():
        with open(os.path.join(d, n), "w") as f:
            f.write(c)
    out = []
    x.textfiles(out)
    for n in files:
        os.remove(os.path.join(d, n))
    os.rmdir(d)
    return out


class TextFiles(unittest.TestCase):
    def test_valid_lines_are_kept(self):
        good = ['# HELP ghostit_cert_expiry_days Days left', '# TYPE ghostit_cert_expiry_days gauge',
                'ghostit_cert_expiry_days{name="secrets/pki/gateway.crt",auto="1"} 89', 'ghostit_cert_check_timestamp_seconds 1765800000', 'ghostit_x 1.5e3']
        out = run({"a.prom": "\n".join(good) + "\n"})
        for g in good:
            self.assertIn(g, out)

    def test_bad_lines_are_dropped(self):
        bad = ['evil{a="b} 1', 'x 1 2 3', 'bad name 1', 'ghostit_x{a="b\\"c"} 1', 'ghostit_x{a="b"} nan', '<script>', 'ghostit_x{a=b} 1', '# HELP', 'ghostit_x{} ']
        out = run({"a.prom": "\n".join(bad) + "\n"})
        for b in bad:
            self.assertNotIn(b, out)

    def test_only_prom_files_age_line_and_missing_directory(self):
        out = run({"a.prom": "ghostit_a 1\n", "b.txt": "ghostit_b 2\n"})
        self.assertIn("ghostit_a 1", out); self.assertNotIn("ghostit_b 2", out)
        self.assertTrue(any(l.startswith('ghostit_exporter_textfile_age_seconds{file="a.prom"} ') for l in out))
        self.assertEqual(run({}, directory=False), [])
        x.TEXTFILE_DIR = ""
        o = []; x.textfiles(o); self.assertEqual(o, [])

    def test_large_file_is_cut(self):
        out = run({"a.prom": "ghostit_a 1\n" * 20000})
        self.assertLess(len(out), 6000)


if __name__ == "__main__":
    unittest.main()
