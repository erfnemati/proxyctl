import os
import unittest

from proxyctl.platform import Paths


class PathsTest(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "Linux file modes and paths")
    def test_root_prefix(self):
        self.assertEqual(Paths().state, "/var/lib/proxyctl/state.json")
        p = Paths("/tmp/r")
        self.assertEqual(p.config, "/tmp/r/etc/proxyctl/config.toml")
        self.assertEqual(p.cores("xray"), "/tmp/r/var/lib/proxyctl/cores/xray")
        self.assertEqual(p.lock, "/tmp/r/run/proxyctl/lock")
        self.assertEqual(p.units, "/tmp/r/etc/systemd/system")
