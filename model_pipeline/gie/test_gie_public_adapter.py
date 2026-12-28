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


NS = "http://schemas.microsoft.com/win/2004/08/events/event"


def xml_event(eid, t, data):
    d = "".join("<Data Name='%s'>%s</Data>" % (k, v) for k, v in data.items())
    return ("<Event xmlns='%s'><System><Provider Name='Microsoft-Windows-Sysmon'/><EventID>%d</EventID><TimeCreated SystemTime='%s'/>"
            "<Computer>h</Computer></System><EventData>%s</EventData></Event>" % (NS, eid, t, d))


class AtlasXml(unittest.TestCase):
    """Shape written from the first lines of a real ATLASv2 Sysmon file (namespaced <Events>, 7-digit SystemTime); not real data."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        for kind, name, n in (("benign", "sysmon-h1-benign-1", 40), ("attack", "sysmon-h1-s1", 40)):
            dd = os.path.join(self.d, "data", kind, "h1", "sysmon"); os.makedirs(dd)
            ev = []
            for i in range(n):
                t = "2022-07-%02dT13:%02d:%02d.4905237Z" % (19 if kind == "benign" else 20, i // 60, i % 60)
                ev.append(xml_event(1, t, {"Image": "C:\\Windows\\cmd.exe", "ProcessId": 10 + i, "ParentProcessId": 4, "CommandLine": "cmd"}))
                ev.append(xml_event(3, t, {"Image": "C:\\x\\y.exe", "ProcessId": 10 + i, "DestinationIp": "10.0.0.%d" % (i % 5)}))
            ev.reverse()                                        # out of order on purpose: the adapter must sort
            open(os.path.join(dd, name + ".xml"), "w").write("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<Events>" + "".join(ev) + "</Events>")

    def test_reads_xml_sorts_and_labels_by_file(self):
        out = os.path.join(self.d, "out")
        st = A.adapt_atlas(self.d, out)
        self.assertEqual((st["files"], st["runs"], st["events"]), (2, 2, 160))
        walls = [json.loads(l)["wall"] for l in open(os.path.join(out, "events.jsonl"))]
        self.assertEqual(walls, sorted(walls))
        cat = json.load(open(os.path.join(out, "catalogue.json")))
        self.assertEqual({x["id"] for x in cat["scenarios"]}, {"public_benign", "public_attack_atlas_s1"})
        man, cst = C.build_dataset(os.path.join(self.d, "ds"), os.path.join(out, "events.jsonl"), os.path.join(out, "capture.jsonl"), "atlas-fx",
                                   source_kind="public", license_text="fixture", catalogue=cat, scope="host")
        self.assertEqual(man["source_kind"], "public")
        self.assertGreater(man["counts"]["label"].get("benign", 0), 0); self.assertGreater(man["counts"]["label"].get("malicious", 0), 0)

    def test_seven_digit_seconds(self):
        self.assertAlmostEqual(A._t("2022-07-19T13:35:46.490523700Z") % 1, 0.490523, places=5)


class AtlasSecurity(unittest.TestCase):
    """Record shapes copied from the filtered ATLASv2 Security output (4688 hex ids, 5156 direction %%14593 = outbound); values are made up."""

    def rec(self, **kw):
        d = {"id": 4688, "t": "2022-07-19T13:35:46.5061237Z", "rec": 1, "host": "WIN-32-H1", "pid": "0xe58", "ppid": "0xdb8", "exe": "C:\\Windows\\System32\\cmd.exe", "cmd": ""}
        d.update(kw)
        return d

    def test_process_and_outbound_connection_are_mapped_inbound_is_not(self):
        e = A.convert_security(self.rec(), "h1")
        self.assertEqual((e["type"], e["pid"], e["ppid"], e["comm"]), ("process_exec", 0xe58, 0xdb8, "cmd.exe"))
        c = A.convert_security(self.rec(id=5156, pid="1228", exe="\\device\\harddiskvolume1\\windows\\system32\\svchost.exe", dir="%%14593", dst="192.168.223.2"), "h1")
        self.assertEqual((c["type"], c["pid"], c["comm"], c["file"]), ("net_connect", 1228, "svchost.exe", "192.168.223.2"))
        self.assertIsNone(A.convert_security(self.rec(id=5156, dir="%%14592", dst="1.1.1.1"), "h1"))
        self.assertIsNone(A.convert_security(self.rec(id=4663), "h1"))

    def test_ground_truth_clusters_become_runs_and_benign_is_cut_at_first_attack(self):
        d = tempfile.mkdtemp()
        for sub in ("attack/h1/msft-security/groundtruth", "benign/h1/msft-security"):
            os.makedirs(os.path.join(d, sub))
        def w(path, rows):
            with open(os.path.join(d, path), "w") as fh:
                for r in rows:
                    fh.write(json.dumps(r) + "\n")
        atk = [self.rec(rec=i, t="2022-07-19T13:%02d:%02d.0000000Z" % (26, 10 * i % 60 if i < 6 else 59)) for i in range(1, 8)]
        atk[5]["t"] = "2022-07-19T13:40:00.0000000Z"
        atk[6]["t"] = "2022-07-19T13:40:05.0000000Z"
        w("attack/h1/msft-security/msft-security-h1-s1.jsonl", atk)
        open(os.path.join(d, "attack/h1/msft-security/groundtruth/h1_s1"), "w").write("1\n2\n6\n7\n")
        w("benign/h1/msft-security/msft-security-h1-benign-1.jsonl", [self.rec(rec=100 + i, t="2022-07-18T10:00:%02d.0000000Z" % i) for i in range(5)]
          + [self.rec(rec=200, t="2022-07-19T14:00:00.0000000Z")])
        out = os.path.join(d, "o")
        st = A.adapt_atlas_security(d, out)
        self.assertEqual(st["malicious_runs"], 2)                       # events at 13:26:10-13:26:20 and 13:40:00-13:40:05 are two clusters
        self.assertEqual(st["ground_truth_events_found"], 4)
        cap = [json.loads(l) for l in open(os.path.join(out, "capture.jsonl"))]
        starts = [r for r in cap if r["kind"] == "run_start" and r["scenario_id"] == "public_benign"]
        self.assertEqual(len(starts), 1)                                  # day 18 only: the 14:00 benign record on the attack day is after the first attack and is cut
        ends = [r for r in cap if r["kind"] == "run_end" and r["run_id"] == starts[0]["run_id"]]
        self.assertLess(ends[0]["t"], min(r["t"] for r in cap if r["run_id"].startswith("public_attack")))


if __name__ == "__main__":
    unittest.main()
