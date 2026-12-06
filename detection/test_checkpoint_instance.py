"""GHOST_INSTANCE_ID keeps the checkpoint rows of different detection workers apart (stdlib only)."""
import importlib.util, os, unittest

_spec = importlib.util.spec_from_file_location("ckpt_mod", os.path.join(os.path.dirname(os.path.abspath(__file__)), "checkpoint.py"))
ck = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ck)


class FakeStore:
    def __init__(self):
        self.rows = {}
    def save_many(self, items):
        n = 0
        for name, version, payload in items:
            self.rows[name] = {"version": version, "payload": payload, "age_s": 1.0}
            n += 1
        return n
    def load_all(self):
        return dict(self.rows)


class Eng:
    def __init__(self, payload=None):
        self.payload = payload
        self.restored = None


def _install():
    ck.COMPONENTS = (("x", 1, lambda e: e.payload, lambda e, p, age, now: setattr(e, "restored", p) or 1),)


class InstanceTests(unittest.TestCase):
    def setUp(self):
        self._old = (ck.COMPONENTS, os.environ.get("GHOST_INSTANCE_ID"))
        _install()
    def tearDown(self):
        ck.COMPONENTS = self._old[0]
        if self._old[1] is None:
            os.environ.pop("GHOST_INSTANCE_ID", None)
        else:
            os.environ["GHOST_INSTANCE_ID"] = self._old[1]

    def test_default_names_unchanged(self):
        os.environ.pop("GHOST_INSTANCE_ID", None)
        st = FakeStore(); e = Eng({"a": 1})
        ck.Checkpointer(e, store=st).save(force=True)
        self.assertEqual(list(st.rows), ["x"])
        e2 = Eng(); ck.Checkpointer(e2, store=st).load()
        self.assertEqual(e2.restored, {"a": 1})

    def test_two_workers_do_not_collide(self):
        st = FakeStore()
        os.environ["GHOST_INSTANCE_ID"] = "w1"
        c1 = ck.Checkpointer(Eng({"who": 1}), store=st); c1.save(force=True)
        os.environ["GHOST_INSTANCE_ID"] = "w2"
        c2 = ck.Checkpointer(Eng({"who": 2}), store=st); c2.save(force=True)
        self.assertEqual(sorted(st.rows), ["w1:x", "w2:x"])
        os.environ["GHOST_INSTANCE_ID"] = "w1"
        e1 = Eng(); ck.Checkpointer(e1, store=st).load()
        os.environ["GHOST_INSTANCE_ID"] = "w2"
        e2 = Eng(); ck.Checkpointer(e2, store=st).load()
        self.assertEqual((e1.restored, e2.restored), ({"who": 1}, {"who": 2}))

    def test_worker_does_not_read_legacy_or_other_rows(self):
        st = FakeStore()
        st.rows["x"] = {"version": 1, "payload": {"legacy": 1}, "age_s": 1.0}
        os.environ["GHOST_INSTANCE_ID"] = "w3"
        e = Eng(); ck.Checkpointer(e, store=st).load()
        self.assertIsNone(e.restored)

    def test_blank_instance_id_is_default(self):
        os.environ["GHOST_INSTANCE_ID"] = "  "
        st = FakeStore(); ck.Checkpointer(Eng({"a": 1}), store=st).save(force=True)
        self.assertEqual(list(st.rows), ["x"])


if __name__ == "__main__":
    unittest.main()
