"""Fixtures are written from the documented Sysmon field names; they are NOT a real ATLASv2/RADAR download."""
import json, os, sys, tempfile, unittest
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")))
from model_pipeline.gie import public_adapter as A, capture as C

T0 = 1_700_000_000


def sysmon(eid, t, pid=100, **kw):
    d = {"EventID": eid, "UtcTime": "2023-11-14 22:%02d:%02d.000" % divmod(t, 60), "ProcessId": pid, "Image": "C:\\Windows\\System32\\cmd.exe", "Computer": "h1"}
    d.update(kw)
    return d


def write(path, rows):
    with open(path, "w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")


class Adapter(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()

    def p(self, n):
        return os.path.join(self.d, n)

    def test_convert_maps_three_event_kinds_and_skips_others(self):
        e = A.convert(sysmon(1, 5, ParentProcessId=4, CommandLine="cmd /c whoami"))
        self.assertEqual((e["type"], e["comm"], e["pid"], e["ppid"], e["args"]), ("process_exec", "cmd.exe", 100, 4, "cmd /c whoami"))
        n = A.convert(sysmon(3, 6, DestinationIp="10.0.0.9")); self.assertEqual((n["type"], n["file"], n["daddr"]), ("net_connect", "10.0.0.9", "10.0.0.9"))
        w = A.convert(sysmon(11, 7, TargetFilename="C:\\a\\b.docx")); self.assertEqual((w["type"], w["path"]), ("file_write", "C:\\a\\b.docx"))
        self.assertIsNone(A.convert(sysmon(5, 8)))
        nested = {"Event": {"System": {"EventID": {"#text": "1"}, "Computer": "h9"}, "EventData": {"UtcTime": "2023-11-14 22:00:01", "ProcessId": "7", "Image": "/x/y.exe", "ParentProcessId": "2"}}}
        self.assertEqual(A.convert(nested)["comm"], "y.exe")

    def test_time_forms(self):
        self.assertEqual(A._t("2023-11-14T22:13:20Z"), 1_700_000_000.0); self.assertEqual(A._t(1_700_000_000_000), 1_700_000_000.0)
        with self.assertRaises(A.AdapterError): A._t("yesterday")

    def test_out_of_order_is_refused_and_files_merge(self):
        write(self.p("a.jsonl"), [sysmon(1, 10), sysmon(1, 5)])
        write(self.p("i.json"), [])
        json.dump({"hosts": {"h1": {"benign": [[T0, T0 + 60]]}}}, open(self.p("i.json"), "w"))
        with self.assertRaises(A.AdapterError): A.adapt([self.p("a.jsonl")], self.p("i.json"), self.p("o"))
        write(self.p("a.jsonl"), [sysmon(1, 1), sysmon(1, 9)]); write(self.p("b.jsonl"), [sysmon(3, 5, DestinationIp="1.1.1.1")])
        st = A.adapt([self.p("a.jsonl"), self.p("b.jsonl")], self.p("i.json"), self.p("o"))
        walls = [json.loads(l)["wall"] for l in open(self.p("o/events.jsonl"))]
        self.assertEqual(st["events"], 3); self.assertEqual(walls, sorted(walls))

    def test_end_to_end_to_a_public_dataset_with_trusted_labels(self):
        ev = []
        for i in range(0, 60):                       # benign minute: a process start and a file write per second
            ev += [sysmon(1, i, pid=200 + i, ParentProcessId=1, CommandLine="x"), sysmon(11, i, TargetFilename="C:\\u\\f%d.txt" % i)]
        for i in range(60, 120):                     # attack minute: a lot of connections and process starts
            ev += [sysmon(1, i, pid=300 + i, ParentProcessId=1, Image="C:\\Windows\\System32\\powershell.exe"), sysmon(3, i, DestinationIp="203.0.113.%d" % (i % 9))]
        write(self.p("s.jsonl"), ev)
        base = A._t("2023-11-14 22:00:00")
        json.dump({"hosts": {"h1": {"benign": [[base, base + 60]], "attacks": [{"name": "s1", "family": "execution", "attack": "T1059", "t0": base + 60, "t1": base + 120}]}}}, open(self.p("i.json"), "w"))
        A.adapt([self.p("s.jsonl")], self.p("i.json"), self.p("o"))
        man, st = C.build_dataset(self.p("ds"), self.p("o/events.jsonl"), self.p("o/capture.jsonl"), "pub-test", source_kind="public", license_text="CC BY 4.0 (fixture)",
                                  catalogue=json.load(open(self.p("o/catalogue.json"))), scope="host")
        self.assertEqual(man["source_kind"], "public"); self.assertTrue(man["claims_allowed"])
        self.assertIn("CC BY 4.0", man["license"])
        counts = man["counts"]
        self.assertEqual(set(counts["label_provenance"]), {"public_source"})          # trusted provenance, never "ground_truth_scenario" for public data
        self.assertGreater(counts["label"].get("benign", 0), 0); self.assertGreater(counts["label"].get("malicious", 0), 0)
        self.assertGreater(st["rows"], 0)

    def test_attack_needs_name_and_family(self):
        write(self.p("a.jsonl"), [sysmon(1, 1)])
        json.dump({"hosts": {"h1": {"attacks": [{"name": "x", "t0": 1, "t1": 2}]}}}, open(self.p("i.json"), "w"))
        with self.assertRaises(A.AdapterError): A.adapt([self.p("a.jsonl")], self.p("i.json"), self.p("o"))


if __name__ == "__main__":
    unittest.main()
