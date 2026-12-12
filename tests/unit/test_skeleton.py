import contextlib
import io
import os
import shutil
import subprocess
import sys
import unittest

from proxyctl import __version__
from proxyctl.cli import main

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class VersionTest(unittest.TestCase):
    def test_version_command(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(main(["version"]), 0)
        self.assertEqual(out.getvalue().strip(), f"proxyctl {__version__}")

    def test_module_runs(self):
        env = dict(os.environ, PYTHONPATH=os.path.join(ROOT, "src"))
        r = subprocess.run([sys.executable, "-m", "proxyctl", "--version"], env=env,
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0)
        self.assertIn(__version__, r.stdout)


class CheckPublicTest(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import check_public
        self.cp = check_public

    def tearDown(self):
        sys.path.remove(os.path.join(ROOT, "tools"))

    def findings(self, line, deny=()):
        return self.cp.check_line(line, list(deny))

    def test_allowed(self):
        for line in ("vless://11111111-2222-3333-4444-555555555555@example.com:443#de-1",
                     "address = 192.0.2.53 and 198.51.100.0/24, 203.0.113.9",
                     "no_proxy = 127.0.0.1, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16",
                     "probe https://www.gstatic.com/generate_204 via 1.1.1.1",
                     "mail admin@example.org", "http://127.0.0.1:10808", "https://HOST/sub"):
            self.assertEqual(self.findings(line), [], line)

    def test_found(self):
        # Built from pieces, so this file itself stays clean for check_public.
        d = "."
        self.assertTrue(self.findings("server 10" + d + "20.30.40"))
        self.assertTrue(self.findings("see https://intranet" + d + "corp" + d + "ir/x"))
        self.assertTrue(self.findings("mail someone@corp" + d + "ir"))
        self.assertTrue(self.findings("id 3f1c2a7e-9b8d-4c6e-a5f4-" + "0123456789ab"))
        self.assertTrue(self.findings("vless://1111-2222@203.0.114" + d + "5:443"))

    def test_deny_list_hides_term(self):
        found = self.findings("our ACME office", deny=["acme"])
        self.assertEqual(found, ["deny-list entry 1"])

    @unittest.skipUnless(shutil.which("git") and os.path.isdir(os.path.join(ROOT, ".git")),
                         "needs a git checkout")
    def test_repo_is_clean(self):
        self.assertEqual(self.cp.main([]), 0)
