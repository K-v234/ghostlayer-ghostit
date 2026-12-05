"""python3 fl/test_signer_label.py   (stdlib; checks that the service passes the signer label to the Server)"""
import ast, os, unittest

HERE = os.path.dirname(os.path.abspath(__file__))


class T(unittest.TestCase):
    def test_service_passes_model_signer_from_env(self):
        tree = ast.parse(open(os.path.join(HERE, "service.py")).read())
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and getattr(n.func, "id", "") == "Server"]
        self.assertEqual(len(calls), 1)
        kw = {k.arg: k.value for k in calls[0].keywords}
        self.assertIn("model_signer", kw)
        self.assertIn("FL_MODEL_SIGNER", ast.dump(kw["model_signer"]))

    def test_compose_sets_the_label_of_the_installed_key(self):
        c = open(os.path.join(HERE, "..", "docker-compose.fl.yml")).read()
        self.assertIn("FL_MODEL_SIGNER: ghost-fl-model-key-2", c)


if __name__ == "__main__":
    unittest.main()
