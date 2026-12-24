"""Every dashboard API route must be on purpose: public, session-only by design, or guarded. A new route without a guard fails here."""
import ast, glob, os, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
VERBS = {"get", "post", "put", "patch", "delete", "api_route"}
PUBLIC = {("GET", "/api/health"), ("GET", "/api/ready"), ("POST", "/api/auth/login"), ("POST", "/api/alerts/grafana")}   # grafana: shared bearer token
SESSION_ONLY = {("POST", "/api/auth/logout"), ("GET", "/me")}
# erasure approvals list: platform operators only, checked by hand; the route must keep calling both of these
CUSTOM = {("GET", "/api/compliance/erasure/pending"): {"has", "_scope"}}
GUARD_NAMES = {"scope", "_isolation_decide", "authorize", "is_platform", "require_identity"}


def routes():
    out = []
    for path in sorted(glob.glob(os.path.join(HERE, "*.py"))):
        if os.path.basename(path).startswith("test_"):
            continue
        tree = ast.parse(open(path).read())
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for d in fn.decorator_list:
                if not (isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and d.func.attr in VERBS
                        and d.args and isinstance(d.args[0], ast.Constant) and isinstance(d.args[0].value, str)):
                    continue
                methods = [d.func.attr.upper()]
                if d.func.attr == "api_route":
                    methods = []
                    for k in d.keywords:
                        if k.arg == "methods":
                            methods = [e.value for e in k.value.elts]
                names = set()
                for n in ast.walk(fn):
                    if isinstance(n, ast.Call):
                        f = n.func
                        names.add(f.attr if isinstance(f, ast.Attribute) else getattr(f, "id", ""))
                sess = "verify_session" in ast.unparse(fn)
                for m in methods:
                    out.append((m, d.args[0].value, os.path.basename(path), sess, names))
    return out


class RouteGuards(unittest.TestCase):
    def test_enough_routes_were_found(self):
        self.assertGreaterEqual(len(routes()), 40)

    def test_every_route_is_public_or_guarded(self):
        bad = []
        for m, p, f, sess, names in routes():
            if (m, p) in PUBLIC:
                continue
            if not sess:
                bad.append("%s %s (%s): no session dependency" % (m, p, f))
            elif (m, p) in CUSTOM:
                if not CUSTOM[(m, p)] <= names:
                    bad.append("%s %s (%s): its custom guard changed" % (m, p, f))
            elif (m, p) not in SESSION_ONLY and not any("require" in n or n in GUARD_NAMES for n in names):
                bad.append("%s %s (%s): no permission or identity guard" % (m, p, f))
        self.assertEqual(bad, [], "unguarded routes: %s" % bad)

    def test_allow_lists_do_not_rot(self):
        have = {(m, p) for m, p, _f, _s, _n in routes()}
        self.assertEqual((PUBLIC | SESSION_ONLY | set(CUSTOM)) - have, set())

    def test_pipeline_proxy_and_webhook_are_checked(self):
        by = {(m, p): n for m, p, _f, _s, n in routes()}
        self.assertIn("authorize", by[("GET", "/api/pipeline/{path:path}")])
        self.assertIn("compare_digest", by[("POST", "/api/alerts/grafana")])


if __name__ == "__main__":
    unittest.main()
