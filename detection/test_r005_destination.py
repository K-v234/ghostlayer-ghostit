import os, re, unittest
HERE = os.path.dirname(os.path.abspath(__file__))
SRC = open(os.path.join(HERE, "rules.py"), encoding="utf-8").read()
m = re.search(r'if \((type_ == "connect" and comm in \("bash".*?)\):\n\s+return Detection\(\s*rule_id\s*=\s*"R005"', SRC, re.S)
assert m, "R005 condition not found in rules.py"
COND = m.group(1)

def fires(comm, daddr, dport, type_="connect"):
    return bool(eval("(" + COND + ")", {}, {"type_": type_, "comm": comm, "daddr": daddr, "dport": dport}))

class T(unittest.TestCase):
    def test_real_external_destination_fires(self):
        self.assertTrue(fires("bash", "203.0.113.9", 443))
        self.assertTrue(fires("sh", "192.0.2.1", 9))
        self.assertTrue(fires("zsh", "10.1.2.3", "8080"))
        self.assertTrue(fires("dash", "2001:db8::1", 22))
    def test_no_address_or_port_zero_is_not_a_network_connection(self):
        self.assertFalse(fires("bash", "", 0))
        self.assertFalse(fires("bash", None, 0))
        self.assertFalse(fires("bash", "203.0.113.9", 0))
        self.assertFalse(fires("bash", "203.0.113.9", "0"))
        self.assertFalse(fires("bash", "203.0.113.9", None))
        self.assertFalse(fires("bash", "203.0.113.9", ""))
    def test_loopback_is_ignored(self):
        for a in ("127.0.0.1", "127.0.0.53", "::1", "0.0.0.0", "::", "1.0.0.127", "0.0.0.127", "11.0.0.127", "10.0.0.127"):
            self.assertFalse(fires("bash", a, 5432), a)
    def test_only_shells_and_connect(self):
        self.assertFalse(fires("curl", "203.0.113.9", 443))
        self.assertFalse(fires("bash", "203.0.113.9", 443, type_="tcp_connect"))
    def test_garbage_port_does_not_crash(self):
        self.assertFalse(fires("bash", "203.0.113.9", "abc"))
if __name__ == "__main__":
    unittest.main()
