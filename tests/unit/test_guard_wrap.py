"""guard wrap: the desktop entries it writes (pure parts and the file writing as this user)."""
import os
import tempfile
import unittest

from proxyctl.guard import wrap
from proxyctl.platform import Paths

SYSTEM_ENTRY = """[Desktop Entry]
Name=v2rayN
Exec=/opt/v2rayN/v2rayN %U
TryExec=/opt/v2rayN/v2rayN
Icon=/opt/v2rayN/v2rayN.png
Type=Application

[Desktop Action quit]
Name=Quit
Exec=/opt/v2rayN/v2rayN --quit
"""


class WrapTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.home = os.path.join(self.root, "home/alice")
        d = os.path.join(self.root, "usr/share/applications")
        os.makedirs(d)
        with open(os.path.join(d, "v2rayN.desktop"), "w") as f:
            f.write(SYSTEM_ENTRY)
        self.paths = Paths(self.root)

    def tearDown(self):
        self.tmp.cleanup()

    def test_files(self):
        files, argv = wrap.plan_files(self.paths, self.home, "proxyctl-out")
        self.assertEqual(argv, ["/opt/v2rayN/v2rayN"])
        menu = files[".local/share/applications/v2rayN.desktop"]
        self.assertIn('Exec=sg proxyctl-out -c "/opt/v2rayN/v2rayN"', menu)
        self.assertIn(wrap.MARK, menu)
        self.assertNotIn("TryExec", menu)
        self.assertIn("Exec=/opt/v2rayN/v2rayN --quit", menu)    # actions untouched
        auto = files[wrap.AUTOSTART]
        self.assertIn("Icon=/opt/v2rayN/v2rayN.png", auto)
        self.assertIn('Exec=sg proxyctl-out -c "/opt/v2rayN/v2rayN"', auto)

    def test_quoting(self):
        line = wrap.wrapped_exec("g", ["/opt/my app/v2rayN", "--x=$HOME"])
        self.assertEqual(line, "sg g -c \"'/opt/my app/v2rayN' '--x=\\$HOME'\"")

    def test_write_and_remove_as_this_user(self):
        files, _ = wrap.plan_files(self.paths, self.home, "g")
        uid, gid = os.getuid(), os.getgid()
        self.assertEqual(wrap.as_user(uid, gid, wrap._write_files(self.home, files)), 0)
        for rel in files:
            self.assertTrue(os.path.exists(os.path.join(self.home, rel)))
        # our own entry is not taken for v2rayN's on a second wrap
        name, text = wrap.find_entry(self.paths, self.home)
        self.assertNotIn(wrap.MARK, text)
        other = os.path.join(self.home, ".config/autostart/other.desktop")
        with open(other, "w") as f:
            f.write("[Desktop Entry]\n")
        self.assertEqual(wrap.as_user(uid, gid, wrap._remove_files(
            self.home, list(files) + [".config/autostart/other.desktop"])), 0)
        for rel in files:
            self.assertFalse(os.path.exists(os.path.join(self.home, rel)))
        self.assertTrue(os.path.exists(other))     # not ours: kept

    def test_no_entry(self):
        os.unlink(os.path.join(self.root, "usr/share/applications/v2rayN.desktop"))
        with self.assertRaises(wrap.GuardError):
            wrap.plan_files(self.paths, self.home, "g")
        files, argv = wrap.plan_files(self.paths, self.home, "g", exe="/opt/v2rayN/v2rayN")
        self.assertEqual(list(files), [wrap.AUTOSTART])


if __name__ == "__main__":
    unittest.main()
