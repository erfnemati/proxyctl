import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from proxyctl import cores, settings
from proxyctl.cli import build_parser, main
from proxyctl.platform import Paths
from tests.unit.fakes import FakePlatform
from tests.unit.test_links import FIXTURES, fixture_links

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class CliTest(unittest.TestCase):
    """The command tree under --root, with no core installed (changes are saved only)."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        # never the real machine: no systemctl, no sockets
        patch = mock.patch("proxyctl.cli.common.current_platform", FakePlatform)
        patch.start()
        self.addCleanup(patch.stop)

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *argv, stdin=None):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            if stdin is not None:
                import sys
                old, sys.stdin = sys.stdin, io.StringIO(stdin)
            try:
                rc = main(["--root", self.root, "--no-color", *argv])
            except SystemExit as e:
                rc = e.code
            finally:
                if stdin is not None:
                    sys.stdin = old
        return rc, out.getvalue(), err.getvalue()

    def ok(self, *argv, **kw):
        rc, out, err = self.run_cli(*argv, **kw)
        self.assertEqual(rc, 0, f"{argv}: {err}")
        return out

    def state(self):
        with open(os.path.join(self.root, "var/lib/proxyctl/state.json")) as f:
            return json.load(f)

    def add_all(self):
        with open(os.path.join(FIXTURES, "links.txt")) as f:
            return self.ok("add", "-", stdin=f.read())

    def test_add_list_json(self):
        out = self.add_all()
        self.assertIn("added: DE-1, NL-reality", out)
        rows = json.loads(self.ok("list", "--json"))
        self.assertEqual(len(rows), 13)
        self.assertEqual(rows[1]["kind"], "vless/reality")
        text = self.ok("conn", "list")
        self.assertIn("  1  DE-1", text)
        for link in fixture_links():   # no secret or address ever shows in a list
            secret = link.split("://")[1].split("@")[0]
            if "@" in link and len(secret) > 8:
                self.assertNotIn(secret, text)
        self.assertNotIn("example.com", text)

    def test_skips_and_duplicates(self):
        self.add_all()
        rc, out, err = self.run_cli("add", fixture_links()[0], "hysteria2://k@example.com:1")
        self.assertEqual(rc, 1)
        self.assertIn("skipped 1: already there as DE-1", out)
        self.assertIn("nothing added", err)
        rc, out, _ = self.run_cli("add", "vless://k@example.com:1?type=quic#q")
        self.assertEqual(rc, 1)
        self.assertIn("transport 'quic' is not supported", out)
        self.assertEqual(len(self.state()["connections"]), 13)

    def test_add_with_name(self):
        self.ok("add", fixture_links()[0], "--name", "mine")
        self.assertEqual(self.state()["connections"][0]["name"], "mine")

    def test_routes(self):
        self.add_all()
        self.ok("route", "add", "geosite:openai", "example.org", "--via", "1")
        self.ok("route", "add", "geoip:ir", "--via", "direct", "--always")
        self.ok("route", "add", "keyword:ads", "--via", "block", "--at", "1")
        routes = self.state()["routes"]
        self.assertEqual([r["via"] for r in routes], ["block", "DE-1", "direct"])
        self.assertEqual(routes[1]["match"], ["geosite:openai", "domain:example.org"])
        self.ok("route", "move", "3", "1")
        self.assertEqual([r["via"] for r in self.state()["routes"]], ["direct", "block", "DE-1"])
        self.ok("route", "remove", "1", "2")
        self.assertEqual(len(self.state()["routes"]), 1)
        rc, _, err = self.run_cli("route", "add", "keyword:x", "--via", "nope")
        self.assertEqual(rc, 1)
        self.assertIn("no such connection", err)
        rc, _, _ = self.run_cli("route", "remove", "9")
        self.assertEqual(rc, 1)
        self.assertEqual(json.loads(self.ok("route", "list", "--json"))[0]["number"], 1)

    def test_auto_route_and_status(self):
        self.add_all()
        self.ok("route", "add", "geosite:google", "--via", "auto")
        self.ok("route", "add", "regexp:.*", "0.0.0.0/0", "::/0", "--via", "direct")
        self.assertEqual([r["via"] for r in self.state()["routes"]], ["auto", "direct"])
        self.assertNotIn("auto routes:", self.ok("status"))      # active is auto already
        self.ok("use", "2")
        out = self.ok("status")
        self.assertIn("active: NL-reality", out)
        self.assertIn("auto routes:", out)
        self.assertIn("geosite:google -> auto", out)
        self.assertNotIn("gone", out)
        self.assertIsNone(json.loads(self.ok("status", "--json"))["auto_routes_use"])

    def test_pins_use_rename_remove(self):
        self.add_all()
        self.ok("pin", "add", "10810", "NL-reality")
        rc, _, err = self.run_cli("pin", "add", "10808", "DE-1")
        self.assertEqual(rc, 1)
        self.assertIn("core's own", err)
        self.ok("use", "2")
        self.ok("route", "add", "geosite:openai", "--via", "NL-reality")
        self.ok("conn", "rename", "NL-reality", "nl")
        st = self.state()
        self.assertEqual((st["active"], st["pins"], st["routes"][0]["via"]), ("nl", {"10810": "nl"},
                                                                            "nl"))
        out = self.ok("remove", "nl")
        self.assertIn("unpinned port 10810", out)
        self.assertIn("route 1 now blocks", out)
        st = self.state()
        self.assertEqual((st["active"], st["pins"]), ("auto", {}))
        self.assertIn("gone, so blocked", self.ok("status"))
        self.ok("pin", "add", "10811", "DE-1")
        self.ok("pin", "remove", "10811")
        rc, _, _ = self.run_cli("pin", "remove", "10811")
        self.assertEqual(rc, 1)

    def test_remove_last_refused(self):
        self.ok("add", fixture_links()[0])
        rc, _, err = self.run_cli("remove", "1")
        self.assertEqual(rc, 1)
        self.assertIn("no connections", err)

    def test_show_and_export(self):
        self.add_all()
        out = self.ok("conn", "show", "DE-1")
        self.assertIn("vless/ws/tls", out)
        self.assertNotIn("example.com", out)
        rc, _, err = self.run_cli("conn", "export", "DE-1")
        self.assertEqual(rc, 1)
        self.assertIn("terminal", err)

    def test_import_config(self):
        cfg = {"outbounds": [{"tag": "proxy", "protocol": "vless", "settings": {"vnext": []},
                              "streamSettings": {"sockopt": {"dialerProxy": "front"}}},
                             {"tag": "front", "protocol": "socks", "settings": {}},
                             {"tag": "direct", "protocol": "freedom"}]}
        path = os.path.join(self.root, "cfg.json")
        with open(path, "w") as f:
            json.dump(cfg, f)
        out = self.ok("conn", "import-config", path, "--name", "office")
        self.assertIn("added: office (vless, via 1 more)", out)
        c = self.state()["connections"][0]
        self.assertEqual((c["raw_core"], len(c["raw"]), c["origin"]["kind"]), ("xray", 2, "config"))
        rc, _, err = self.run_cli("conn", "import-config", path)
        self.assertEqual(rc, 1)
        self.assertIn("already there", err)

    def test_status_json_and_usage(self):
        st = json.loads(self.ok("status", "--json"))
        self.assertEqual((st["mode"], st["core"]["installed"]), ("managed", False))
        rc, _, _ = self.run_cli("nonsense")
        self.assertEqual(rc, 2)
        rc, _, _ = self.run_cli()
        self.assertEqual(rc, 2)
        rc, _, err = self.run_cli("route", "add", "bad", "--via", "direct")
        self.assertEqual(rc, 1)

    def test_bad_config_is_reported(self):
        os.makedirs(os.path.join(self.root, "etc/proxyctl"))
        with open(os.path.join(self.root, "etc/proxyctl/config.toml"), "w") as f:
            f.write("[proxy]\nprot = 1\n")
        rc, _, err = self.run_cli("status")
        self.assertEqual((rc, "proxy.prot" in err), (1, True))

    def test_every_command_has_help(self):
        def walk(parser, path):
            for action in parser._actions:
                if action.__class__.__name__ == "_SubParsersAction":
                    for name, sub in action.choices.items():
                        self.assertTrue(sub.description, f"{path} {name}")
                        walk(sub, f"{path} {name}")
        walk(build_parser(), "proxyctl")


class DataTest(unittest.TestCase):
    def test_shipped_unit_is_the_generated_one(self):
        unit = cores.get("xray", Paths("/")).unit(settings.Settings())
        with open(os.path.join(ROOT, "src/proxyctl/data/proxyctl-core.service")) as f:
            self.assertEqual(f.read(), unit)
