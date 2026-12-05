"""python3 -m unittest test_sidestores_routes   (run in pipeline/; stdlib only)
Guards the side-store split: the main pipeline forwards every route that reaches a DuckDB side store to the side-stores
instance, and no route mixes a side store with ingestion state (hot buffer, Parquet, legacy DB), because those two live in
different processes."""
import ast, os, re, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
TREE = ast.parse(open(os.path.join(HERE, "server_v2.py")).read())
CE = os.path.join(HERE, "..", "causal-engine")
CE_MODS = {f[:-3] for f in os.listdir(CE) if f.endswith(".py") and not f.startswith("test_")}
STORES = {a.name for n in ast.walk(TREE) if isinstance(n, ast.ImportFrom) and n.module in CE_MODS for a in n.names if a.name[:1].isupper()}
SINGLETON = re.compile(r"_(CORTEX|DNA|AT|TM|WORLD|MESH)\w*(SINGLETON|KEEPER)", re.I)
STATE = re.compile(r"(HOT_BUFFER|HOT_LOCK|HOST_BUFFERS|PARQUET_DIR|LEGACY_DB|events_all|EVENT_SEQ|hot_to_result|_redis)")
FUNCS = {n.name: n for n in TREE.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}


def direct(fn):
    st, state, calls = set(), set(), set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Name):
            if n.id in STORES or SINGLETON.search(n.id): st.add(n.id)
            if STATE.search(n.id): state.add(n.id)
            if n.id in FUNCS and n.id != fn.name: calls.add(n.id)
        elif isinstance(n, ast.Constant) and isinstance(n.value, str) and STATE.search(n.value) and len(n.value) < 60:
            state.add(n.value)
    return st, state, calls


D = {k: direct(v) for k, v in FUNCS.items()}


def closure(name, seen=None):
    seen = seen if seen is not None else set()
    if name in seen: return set(), set()
    seen.add(name)
    st, state, calls = D[name]
    st, state = set(st), set(state)
    for c in calls:
        a, b = closure(c, seen); st |= a; state |= b
    return st, state


ROUTES = []
for _name, _fn in FUNCS.items():
    for d in _fn.decorator_list:
        if isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute) and getattr(d.func.value, "id", "") == "app" and d.func.attr in ("get", "post", "put", "delete") and d.args:
            ROUTES.append((d.args[0].value, _name))
PREFIXES = None
for _n in TREE.body:
    if isinstance(_n, ast.Assign) and any(getattr(t, "id", "") == "FORWARD_PREFIXES" for t in _n.targets):
        PREFIXES = tuple(ast.literal_eval(_n.value))


class T(unittest.TestCase):
    def test_found_the_routes_and_stores(self):
        self.assertGreater(len(ROUTES), 40)
        self.assertIn("Cortex", STORES); self.assertIn("BehavioralDNA", STORES); self.assertIsNotNone(PREFIXES)

    def test_every_store_route_is_forwarded(self):
        missing = [p for p, f in ROUTES if closure(f)[0] and not p.startswith(PREFIXES)]
        self.assertEqual(missing, [])

    def test_routes_without_a_store_stay_in_the_main_pipeline(self):
        wrongly = [p for p, f in ROUTES if not closure(f)[0] and p.startswith(PREFIXES)]
        self.assertEqual(wrongly, [])

    def test_no_route_mixes_a_store_with_ingestion_state(self):
        mixed = [(p, sorted(closure(f)[1])) for p, f in ROUTES if closure(f)[0] and closure(f)[1]]
        self.assertEqual(mixed, [])

    def test_no_store_is_used_outside_route_handlers(self):
        route_funcs = {f for _, f in ROUTES}
        helpers_of_routes = set()
        for _, f in ROUTES:
            helpers_of_routes |= {c for c in D[f][2]}
        entry = [n for n in ("main", "run_tcp_server", "run_heartbeat_server", "_flush_loop", "_retention_cleanup") if n in FUNCS]
        self.assertTrue(entry)
        for n in entry:
            self.assertEqual(closure(n)[0], set(), n)
        for stmt in TREE.body:
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Import, ast.ImportFrom)): continue
            names = {x.id for x in ast.walk(stmt) if isinstance(x, ast.Name)}
            self.assertEqual(names & STORES, set(), ast.dump(stmt)[:80])

    def test_known_paths(self):
        for p in ("/cortex/contribute", "/cortex", "/cortex/123", "/behavioral-dna/check", "/adaptive-thresholds/observe-batch", "/temporal-memory/sighting",
                  "/explain/9", "/identity-risk", "/worldmodel/observe", "/replay/record", "/governor/evaluate"):
            self.assertTrue(p.startswith(PREFIXES), p)
        for p in ("/metrics", "/health", "/stats", "/events", "/alerts", "/top", "/hunt", "/admin/flush", "/predict/x", "/agent/version"):
            self.assertFalse(p.startswith(PREFIXES), p)


if __name__ == "__main__":
    unittest.main()
