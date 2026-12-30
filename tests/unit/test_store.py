import json
import os
import stat
import tempfile
import threading
import unittest
from unittest import mock

from proxyctl import store as store_mod
from proxyctl.model import State
from proxyctl.store import Store, StoreError
from tests.unit.test_model import load_fixture


class StoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "lib", "state.json")

    def tearDown(self):
        self.tmp.cleanup()

    def test_missing_is_empty(self):
        self.assertEqual(Store(self.path).load(), State())

    @unittest.skipIf(os.name == "nt", "Linux file modes and paths")
    def test_save_load_mode(self):
        st = Store(self.path)
        s = State.from_dict(load_fixture("state-v1.json"))
        st.save(s)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.assertEqual(Store(self.path).load(), s)
        self.assertEqual([f for f in os.listdir(os.path.dirname(self.path))], ["state.json"])

    def test_bad_files(self):
        os.makedirs(os.path.dirname(self.path))
        for text in ("{", "[]", '{"version": 99}', '{"version": 1, "active": 5}'):
            with open(self.path, "w") as f:
                f.write(text)
            with self.assertRaises(StoreError, msg=text):
                Store(self.path).load()

    def test_upgrade_keeps_old_file(self):
        os.makedirs(os.path.dirname(self.path))
        with open(self.path, "w") as f:
            json.dump({"version": 1, "active": "auto", "old": True}, f)

        def up(d):
            d = dict(d)
            d.pop("old")
            return d

        with mock.patch.object(store_mod, "SCHEMA_VERSION", 2), \
                mock.patch.object(store_mod, "UPGRADES", {1: up}), \
                mock.patch("proxyctl.model.SCHEMA_VERSION", 2):
            st = Store(self.path)
            s = st.load()
            self.assertEqual(s.version, 2)
            st.save(s)
        with open(self.path + ".v1") as f:
            self.assertTrue(json.load(f)["old"])
        with open(self.path) as f:
            self.assertEqual(json.load(f)["version"], 2)

    def test_lock_serialises(self):
        st = Store(self.path)
        order = []
        with st.locked():
            t = threading.Thread(target=lambda: (st.locked().__enter__(), order.append("b")))
            t.start()
            t.join(0.2)
            order.append("a")
        t.join(2)
        self.assertEqual(order, ["a", "b"])
