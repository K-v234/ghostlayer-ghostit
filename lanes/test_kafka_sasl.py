import ast
import os
import re
import tempfile
import unittest

FILES = {"lanes/storage_lane.py": 1, "lanes/raw_archive_writer.py": 2, "lanes/alert_enricher.py": 1, "lanes/topic_source.py": 1,
         "lanes/archive_writer.py": 1, "detection/alert_publisher.py": 1, "gcrf/adapters.py": 2}
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def helper(path):
    src = open(os.path.join(ROOT, path)).read()
    node = next(n for n in ast.parse(src).body if isinstance(n, ast.FunctionDef) and n.name == "_kafka_sasl")
    ns = {"os": os}
    exec(compile(ast.Module([node], []), path, "exec"), ns)
    return ns["_kafka_sasl"], src


class KafkaSasl(unittest.TestCase):
    def setUp(self):
        self.old = {k: os.environ.pop(k, None) for k in ("GHOST_KAFKA_SASL_USER", "GHOST_KAFKA_SASL_PASS_FILE", "GHOST_KAFKA_CA_FILE")}

    def tearDown(self):
        for k, v in self.old.items():
            os.environ.pop(k, None)
            if v is not None:
                os.environ[k] = v

    def test_every_client_uses_the_helper(self):
        for path, n in FILES.items():
            _, src = helper(path)
            self.assertEqual(len(re.findall(r"\b(?:Consumer|Producer|AdminClient)\(\{\*\*_kafka_sasl\(\), ", src)), n, path)
            self.assertEqual(len(re.findall(r"\b(?:Consumer|Producer|AdminClient)\(\{(?!\*\*_kafka_sasl)", src)), 0, path)

    def test_unset_means_no_change(self):
        for path in FILES:
            self.assertEqual(helper(path)[0](), {}, path)

    def test_configured_gives_scram_settings(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("s3cret\n")
        os.environ["GHOST_KAFKA_SASL_USER"] = "svc-x"
        os.environ["GHOST_KAFKA_SASL_PASS_FILE"] = f.name
        try:
            for path in FILES:
                c = helper(path)[0]()
                self.assertEqual((c["sasl.mechanism"], c["sasl.username"], c["sasl.password"], c["security.protocol"]),
                                 ("SCRAM-SHA-256", "svc-x", "s3cret", "SASL_PLAINTEXT"), path)
        finally:
            os.unlink(f.name)

    def test_ca_file_switches_to_tls(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("s3cret\n")
        os.environ["GHOST_KAFKA_SASL_USER"] = "svc-x"
        os.environ["GHOST_KAFKA_SASL_PASS_FILE"] = f.name
        os.environ["GHOST_KAFKA_CA_FILE"] = "/run/secrets/kafka_ca.crt"
        try:
            for path in FILES:
                c = helper(path)[0]()
                self.assertEqual((c["security.protocol"], c["ssl.ca.location"], c["sasl.mechanism"]),
                                 ("SASL_SSL", "/run/secrets/kafka_ca.crt", "SCRAM-SHA-256"), path)
        finally:
            os.unlink(f.name)

    def test_user_without_password_file_fails_loudly(self):
        os.environ["GHOST_KAFKA_SASL_USER"] = "svc-x"
        os.environ["GHOST_KAFKA_SASL_PASS_FILE"] = "/nonexistent/pw"
        with self.assertRaises(OSError):
            helper("lanes/storage_lane.py")[0]()


if __name__ == "__main__":
    unittest.main()
