"""WI-IN-01. Run: python3 scripts/deploy/test_validate_profile.py"""
import os, sys, tempfile, unittest
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import validate_profile as V


def write(d, name, text):
    with open(os.path.join(d, name), "w") as f:
        f.write(text)


class Validate(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.profiles = {"version": 1, "profiles": {
            "p": {"compose_files": ["a.yml"], "public_ports": ["web:8443"], "allow_privileged": [], "required_env": ["TOKEN"]},
            "empty": {"compose_files": [], "status": "needs-lab-capture"}}}

    def run_p(self, text, env=None, name="p"):
        write(self.d, "a.yml", text)
        return V.validate(name, self.profiles, self.d, {"TOKEN": "x"} if env is None else env)

    def test_clean_profile_resolves(self):
        rc, out = self.run_p("services:\n  web:\n    image: x\n    ports: ['8443:8443']\n  db:\n    image: y\n    ports: ['127.0.0.1:5432:5432']\n")
        self.assertEqual((rc, out["errors"]), (0, []))
        self.assertEqual(sorted(out["plan"]), ["db", "web"])

    def test_missing_variable_without_default_is_an_error_with_default_is_fine(self):
        rc, out = self.run_p("services:\n  web:\n    image: x\n    environment: ['A=${NEEDED}', 'B=${OPT:-1}']\n")
        self.assertEqual(rc, 1)
        self.assertTrue(any("NEEDED" in e for e in out["errors"]))
        self.assertFalse(any("OPT" in e for e in out["errors"]))
        rc, out = self.run_p("services:\n  web:\n    image: x\n    environment: ['A=${NEEDED}']\n", env={"TOKEN": "x", "NEEDED": "1"})
        self.assertEqual(rc, 0)

    def test_required_env_must_be_present(self):
        rc, out = self.run_p("services:\n  web:\n    image: x\n", env={})
        self.assertEqual(rc, 1)
        self.assertTrue(any("TOKEN" in e for e in out["errors"]))

    def test_unlisted_public_port_is_an_error_loopback_and_default_bind_are_judged_correctly(self):
        rc, out = self.run_p("services:\n  web:\n    image: x\n    ports: ['9999:9999']\n  c:\n    image: y\n    ports: ['${BIND:-0.0.0.0}:9444:9444']\n  d:\n    image: z\n    ports: ['${BIND:-127.0.0.1}:9000:9000']\n")
        errs = " ".join(out["errors"])
        self.assertIn("web publishes port 9999", errs)
        self.assertIn("c publishes port 9444", errs)
        self.assertNotIn("d publishes", errs)

    def test_privileged_hostnet_socket_and_caps_are_refused(self):
        rc, out = self.run_p("services:\n  a:\n    image: x\n    privileged: true\n  b:\n    image: x\n    network_mode: host\n  c:\n    image: x\n    volumes: ['/var/run/docker.sock:/s']\n  d:\n    image: x\n    cap_add: [NET_ADMIN]\n")
        self.assertEqual(rc, 1)
        self.assertEqual(sum("not allowed by the profile" in e for e in out["errors"]), 4)

    def test_missing_or_broken_file_and_empty_profile(self):
        self.profiles["profiles"]["p"]["compose_files"] = ["a.yml", "nope.yml"]
        rc, out = self.run_p("services: {}\n")
        self.assertTrue(any("nope.yml" in e for e in out["errors"]))
        rc, out = self.run_p("services: [", name="p")
        self.assertEqual(rc, 1)
        rc, out = V.validate("empty", self.profiles, self.d, {})
        self.assertEqual(rc, 2)
        rc, out = V.validate("nosuch", self.profiles, self.d, {})
        self.assertEqual(rc, 1)

    def test_the_repo_dev_profile_resolves_when_its_variables_are_given(self):
        import yaml
        prof = yaml.safe_load(open(os.path.join(V.ROOT0, "deploy", "profiles.yml")))
        rc, out = V.validate("dev", prof, V.ROOT0, {"GRAFANA_ADMIN_PASSWORD": "x"})
        self.assertEqual((rc, out["errors"]), (0, []))
        self.assertEqual(V.validate("production", prof, V.ROOT0, {})[0], 2)     # not captured yet: reported, never guessed


if __name__ == "__main__":
    unittest.main()
