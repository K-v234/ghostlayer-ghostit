"""Decoy listeners: record who touched the port, send nothing back, never store the payload, never raise.
Run: cd deception/honeypots && python3 -m unittest test_decoy_listener"""
import ast, os, re, socket, sys, threading, time, unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "canary"))
import decoy_listener as D


class Fwd:
    def __init__(self, boom=False):
        self.sent, self.boom = [], boom

    def send(self, a):
        if self.boom:
            raise RuntimeError("broker down")
        self.sent.append(a)


def run(proto, payload, fwd=None, shut=True, wait_reply=0.4):
    fwd = fwd or Fwd()
    d = D.DecoyListener(proto, 0, fwd, host="127.0.0.1", read_timeout=1.0)
    threading.Thread(target=d.serve_forever, daemon=True).start()
    c = socket.create_connection(("127.0.0.1", d.port), timeout=2)
    if payload:
        c.sendall(payload)
    c.settimeout(wait_reply)
    try:
        reply = c.recv(100)               # b"" = the decoy closed without sending anything
    except socket.timeout:
        reply = None
    c.close()
    for _ in range(40):
        if fwd.sent or d.suppressed:
            break
        time.sleep(0.05)
    d.close()
    return fwd, reply, d


class Behaviour(unittest.TestCase):
    def test_smb2_probe_is_recorded_and_nothing_is_sent_back(self):
        fwd, reply, _ = run("smb", b"\x00\x00\x00\x2f\xfeSMB" + b"A" * 40)
        self.assertEqual(len(fwd.sent), 1)
        a = fwd.sent[0]
        self.assertEqual((a.token_type, a.hit_method, a.hit_by), ("honeypot_smb", "decoy_probe", "127.0.0.1"))
        self.assertEqual(a.extra["probe"], "smb2")
        self.assertIn(reply, (b"", None))
        self.assertNotEqual(reply, b"x")

    def test_payload_is_not_stored_only_a_short_preview(self):
        secret = b"PASSWORD=hunter2-" + b"Z" * 200
        fwd, _, _ = run("mysql", secret)
        blob = repr(fwd.sent[0].extra) + fwd.sent[0].description
        self.assertNotIn("hunter2", blob)
        self.assertLessEqual(len(fwd.sent[0].extra["preview_hex"]), 32)
        self.assertLessEqual(fwd.sent[0].extra["bytes"], D.READ_BYTES)

    def test_rdp_cookie_user_is_captured_and_sanitised(self):
        fwd, _, _ = run("rdp", b"\x03\x00\x00\x2a\x25\xe0\x00\x00\x00\x00\x00Cookie: mstshash=ad<script>min\r\n")
        u = fwd.sent[0].extra["rdp_cookie_user"]
        self.assertTrue(u.startswith("ad") and "<" not in u and ">" not in u)
        self.assertLessEqual(len(u), 32)

    def test_connect_only_is_still_reported(self):
        fwd, _, _ = run("mssql", b"")
        self.assertEqual(fwd.sent[0].extra["probe"], "connect_only")

    def test_rate_limit_counts_instead_of_flooding(self):
        fwd = Fwd()
        d = D.DecoyListener("smb", 0, fwd, host="127.0.0.1", read_timeout=0.3)
        threading.Thread(target=d.serve_forever, daemon=True).start()
        for _ in range(D.RATE_MAX + 4):
            socket.create_connection(("127.0.0.1", d.port), timeout=2).close()
        time.sleep(1.0); d.close()
        self.assertEqual(len(fwd.sent), D.RATE_MAX)
        self.assertGreaterEqual(d.suppressed, 4)

    def test_failing_forwarder_does_not_stop_the_decoy(self):
        d = D.DecoyListener("smb", 0, Fwd(boom=True), host="127.0.0.1", read_timeout=0.3)
        threading.Thread(target=d.serve_forever, daemon=True).start()
        for _ in range(3):
            socket.create_connection(("127.0.0.1", d.port), timeout=2).close()
        time.sleep(0.6)
        c = socket.create_connection(("127.0.0.1", d.port), timeout=2); c.close(); d.close()

    def test_unknown_protocol_refused(self):
        with self.assertRaises(ValueError):
            D.DecoyListener("ftp", 0, Fwd())


class Config(unittest.TestCase):
    def test_off_unless_ports_set_and_bad_entries_skipped(self):
        self.assertEqual(D.start_from_env(Fwd(), env={}), [])
        self.assertEqual(D.parse_ports("smb=4450, rdp=abc, ftp=21, mysql=99999,mssql=1434"), {"smb": 4450, "mssql": 1434})

    def test_port_in_use_is_skipped_not_fatal(self):
        s = socket.socket(); s.bind(("0.0.0.0", 0)); s.listen(1); busy = s.getsockname()[1]
        out = D.start_from_env(Fwd(), env={"GHOST_DECOY_PORTS": "smb=%d,rdp=0" % busy})
        s.close()
        self.assertEqual([x.proto for x in out], [])      # rdp=0 invalid, smb busy: nothing started, nothing raised


class Safety(unittest.TestCase):
    def setUp(self):
        self.src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "decoy_listener.py")).read()

    def test_it_never_sends_to_the_connection(self):
        sends = re.findall(r"\b(conn|c|sock|self\.sock)\.(send|sendall|sendto)\(", self.src)
        self.assertEqual(sends, [])

    def test_no_action_or_process_imports(self):
        bad = []
        for n in ast.walk(ast.parse(self.src)):
            mods = [a.name for a in n.names] if isinstance(n, ast.Import) else [n.module or ""] if isinstance(n, ast.ImportFrom) else []
            bad += [m for m in mods if m.split(".")[0] in ("gcrf", "control", "subprocess", "requests", "pickle", "ctypes")]
        self.assertEqual(bad, [])
        self.assertNotIn("os.system", self.src)


if __name__ == "__main__":
    unittest.main()
