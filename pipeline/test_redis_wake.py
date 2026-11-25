"""Stdlib-only: python3 pipeline/test_redis_wake.py"""
import ast, os, unittest

SRC = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "server_v2.py")).read()


class FakePipe:
    def __init__(self): self.calls, self.executed = [], 0
    def xadd(self, stream, fields, **kw): self.calls.append((stream, fields, kw))
    def execute(self): self.executed += 1


class FakeRedis:
    def __init__(self): self.pipe = FakePipe()
    def pipeline(self, transaction=False): return self.pipe


def _fn(redis, full_calls):
    node = [n for n in ast.parse(SRC).body if isinstance(n, ast.FunctionDef) and n.name == "redis_publish"][0]
    class Log:
        def warning(self, *a): pass
    ns = {"os": os, "get_redis": lambda: redis, "STREAM_CRITICAL": "crit", "STREAM_STANDARD": "std", "STREAM_MAXLEN": 50000,
          "log": Log(), "_redis_publish_full": lambda ev: full_calls.append(len(ev))}
    exec(compile(ast.Module([node], []), "w", "exec"), ns)
    return ns["redis_publish"]


class Wake(unittest.TestCase):
    def setUp(self):
        os.environ.pop("GHOST_REDIS_FULL_PAYLOAD", None)

    def test_mixed_batch_is_two_tiny_entries_not_one_per_event(self):
        r, full = FakeRedis(), []
        ev = [{"score": 10}] * 900 + [{"score": 90}] * 50 + [{"alert": True, "score": 5}] * 50
        _fn(r, full)(ev)
        self.assertEqual(sorted(c[0] for c in r.pipe.calls), ["crit", "std"])
        self.assertTrue(all(c[1] == {"wake": "1"} for c in r.pipe.calls))
        self.assertEqual(r.pipe.executed, 1)
        self.assertEqual(full, [])

    def test_standard_only_batch_publishes_one_entry(self):
        r = FakeRedis(); _fn(r, [])([{"score": 1}] * 5)
        self.assertEqual([c[0] for c in r.pipe.calls], ["std"])

    def test_critical_only_batch_publishes_one_entry(self):
        r = FakeRedis(); _fn(r, [])([{"score": 99}])
        self.assertEqual([c[0] for c in r.pipe.calls], ["crit"])

    def test_empty_batch_and_missing_redis_are_harmless(self):
        r = FakeRedis(); _fn(r, [])([]); self.assertEqual(r.pipe.calls, [])
        _fn(None, [])([{"score": 1}])

    def test_redis_errors_do_not_escape(self):
        class Boom(FakeRedis):
            def pipeline(self, transaction=False): raise RuntimeError("down")
        _fn(Boom(), [])([{"score": 1}])

    def test_flag_restores_the_old_full_payload_path(self):
        os.environ["GHOST_REDIS_FULL_PAYLOAD"] = "1"
        try:
            full = []; _fn(FakeRedis(), full)([{"score": 1}] * 3)
            self.assertEqual(full, [3])
        finally:
            os.environ.pop("GHOST_REDIS_FULL_PAYLOAD", None)


if __name__ == "__main__":
    unittest.main()
