"""init, config, presets and --json, under a temporary root with a fake platform."""
import contextlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

from proxyctl import geo, match, presets, settings
from proxyctl.cli import admin, main
from tests.unit.fakes import FakePlatform

CATEGORIES = {"generic": ("private",), "iran": ("ir",),
              "russia": ("category-ru", "ru-available-only-inside"), "china": ("cn",)}
ADDRESSES = {"generic": "private", "iran": "ir", "russia": "ru", "china": "cn"}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = self.tmp.name
        self.plat = None
        patch = mock.patch("proxyctl.cli.common.current_platform", self.platform)
        patch.start()
        self.addCleanup(patch.stop)
        self.addCleanup(self.tmp.cleanup)

    def platform(self, paths):
        if self.plat is None:
            self.plat = FakePlatform(paths)
        return self.plat

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = main(["--root", self.root, "--no-color", *argv])
        return rc, out.getvalue(), err.getvalue()

    def ok(self, *argv):
        rc, out, err = self.run_cli(*argv)
        self.assertEqual(rc, 0, f"{argv}: {out}{err}")
        return out

    def path(self, rel):
        return os.path.join(self.root, rel)

    def state(self):
        with open(self.path("var/lib/proxyctl/state.json")) as f:
            return json.load(f)

    def geo_files(self, name):
        """--geosite and --geoip files with the categories the preset names."""
        cats = CATEGORIES[name]
        site, ip = self.path(f"{name}-geosite.dat"), self.path(f"{name}-geoip.dat")
        with open(site, "wb") as f:
            f.write(geo.build_geosite({c: [("domain", "example.org")] for c in cats}))
        with open(ip, "wb") as f:
            f.write(geo.build_geoip({ADDRESSES[name]: ["192.0.2.0/24"]}))
        return ["--geosite", site, "--geoip", ip]


class PresetDataTest(unittest.TestCase):
    def test_every_preset_loads_and_is_complete(self):
        self.assertEqual(presets.names(), ["ai-services", "china", "generic", "iran", "russia"])
        for name in presets.names():
            p = presets.load(name)
            self.assertTrue(p.description, name)
            if p.source:
                for url in (p.geosite, p.geoip):
                    self.assertTrue(url.startswith("https://github.com/"), url)
                    self.assertRegex(url, r"/releases/latest/download/[\w.-]+\.dat$")
                needed = presets.needed(p)
                self.assertEqual(set(needed["geosite"]), set(CATEGORIES[name]), name)
            for rule in p.routes + p.dns:
                for text in rule.match:
                    m = match.parse(text)
                    if m.kind in (match.GEOSITE, match.GEOIP):
                        self.assertEqual(m.source, p.source, f"{name}: {text}")

    def test_ai_services_covers_anthropic_addresses(self):
        kill = presets.load("ai-services").kill
        self.assertIn("domain:anthropic.com", kill)
        self.assertEqual(len([k for k in kill if "/" in k]), 3)

    def test_unknown(self):
        with self.assertRaises(presets.PresetError):
            presets.load("../generic")


class PresetCliTest(Base):
    def test_apply_adds_once(self):
        files = self.geo_files("iran")
        out = self.ok("preset", "apply", "iran", *files)
        self.assertIn("applied preset iran", out)
        first = self.state()
        self.assertEqual([r["via"] for r in first["routes"]], ["direct"])
        self.assertTrue(first["routes"][0]["always"])
        self.assertIn("iran", first["geo"])
        self.assertTrue(self.find("geosite-iran.dat"))
        self.assertIn("there already", self.ok("preset", "apply", "iran", *files))
        second = self.state()
        self.assertEqual((second["routes"], second["dns"]), (first["routes"], first["dns"]))

    def find(self, name):
        return any(name in files for _, _, files in os.walk(self.root))

    def test_all_presets_together(self):
        for name in CATEGORIES:
            self.ok("preset", "apply", name, *self.geo_files(name))
        self.ok("preset", "apply", "ai-services")
        s = self.state()
        self.assertEqual(len(s["routes"]), 3)
        self.assertIn("domain:grok.com", s["kill"])
        names = [m for rule in s["dns"] for m in rule["match"]]
        self.assertEqual(len(names), len(set(names)))

    def test_missing_category_installs_nothing(self):
        files = self.geo_files("generic")        # has no "ir"
        rc, _, err = self.run_cli("preset", "apply", "iran", *files)
        self.assertEqual(rc, 1)
        self.assertIn("no category ir", err)
        self.assertFalse(self.find("geosite-iran.dat"))
        self.assertFalse(os.path.exists(self.path("var/lib/proxyctl/state.json")))

    def test_external_mode(self):
        self.ok("init", "--mode", "external")
        self.ok("preset", "apply", "iran", *self.geo_files("iran"))
        self.assertTrue(self.state()["dns"])

    def test_files_without_geo(self):
        rc, _, err = self.run_cli("preset", "apply", "ai-services", "--geosite", "x")
        self.assertEqual(rc, 1)
        self.assertIn("has no geo files", err)


class InitConfigTest(Base):
    def config(self):
        with open(self.path("etc/proxyctl/config.toml")) as f:
            return f.read()

    def test_init_twice(self):
        out = self.ok("init", "--port", "10900")
        self.assertIn("next:", out)
        path = self.path("etc/proxyctl/config.toml")
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        s = settings.loads(self.config())
        self.assertEqual((s.mode, s.proxy.port, s.proxy.api_port), ("managed", 10900, 10809))
        text = self.config()
        self.assertIn("keeping", self.ok("init"))
        self.assertEqual(self.config(), text)
        rc, _, err = self.run_cli("init", "--mode", "external")
        self.assertEqual(rc, 1)
        self.assertIn("config edit", err)

    def test_new_config_variants(self):
        s = settings.loads(admin.new_config("external", 10809))
        self.assertEqual((s.mode, s.proxy.port, s.proxy.api_port), ("external", 10809, 10810))
        self.assertIn("# managed: proxyctl runs the core", admin.new_config("external", None))

    def test_init_bad_preset_changes_nothing(self):
        rc, _, _ = self.run_cli("init", "--preset", "nowhere")
        self.assertEqual(rc, 1)
        self.assertFalse(os.path.exists(self.path("etc/proxyctl/config.toml")))

    def test_init_with_preset(self):
        out = self.ok("init", "--preset", "ai-services")
        self.assertIn("applied preset ai-services", out)
        self.assertIn("domain:claude.ai", self.state()["kill"])

    def test_show_round_trips(self):
        self.ok("init")
        shown = self.ok("config", "show")
        self.assertEqual(settings.loads(shown), settings.loads(self.config()))
        self.assertEqual(json.loads(self.ok("config", "show", "--json"))["mode"], "managed")
        self.assertEqual(self.ok("config", "path").strip(), self.path("etc/proxyctl/config.toml"))

    def test_check_and_edit(self):
        self.ok("init")
        good = self.config()
        self.assertIn("is fine", self.ok("config", "check"))

        def editor(text):
            def run(cmd):
                with open(cmd[-1], "w") as f:
                    f.write(text)
                return 0
            return run

        self.plat.interactive = editor('mode = "external"\n')
        with mock.patch.dict(os.environ, {"EDITOR": "ed"}):
            self.assertIn("saved", self.ok("config", "edit"))
            self.assertEqual(self.config(), 'mode = "external"\n')
            self.plat.interactive = editor('mode = "both"\n')
            with mock.patch("sys.stdin", io.StringIO()):
                rc, _, err = self.run_cli("config", "edit")
        self.assertEqual(rc, 1)
        self.assertEqual(self.config(), 'mode = "external"\n')
        self.assertFalse(os.path.exists(self.path("etc/proxyctl/config.toml.edit")))
        with open(self.path("etc/proxyctl/config.toml"), "w") as f:
            f.write(good + "\nnonsense = [\n")
        rc, out, err = self.run_cli("config", "check")
        self.assertEqual(rc, 1)
        self.assertIn("not valid TOML", err)


class JsonTest(Base):
    def test_every_list_and_status_prints_json(self):
        self.ok("init")
        self.ok("add", "trojan://secret@example.com:443#de-1")
        for cmd in ("status", "list", "conn list", "route list", "pin list", "core list",
                    "geo list", "sub list", "source list", "guard status", "guard kill list",
                    "dns list", "tools list", "tools status", "preset list", "preset show iran",
                    "config show", "config check", "config path", "conn show 1",
                    "geo search openai"):
            with self.subTest(cmd):
                rc, out, err = self.run_cli(*cmd.split(), "--json")
                self.assertEqual(rc, 0, out + err)
                json.loads(out)


class NamesFileTest(Base):
    def names(self):
        with open(self.path("run/proxyctl/names")) as f:
            return f.read().split()

    def test_written_restored_and_turned_off(self):
        self.ok("add", "trojan://secret@example.com:443#de-1")
        self.assertEqual(self.names(), ["de-1"])
        os.unlink(self.path("run/proxyctl/names"))
        self.ok("list")
        self.assertEqual(self.names(), ["de-1"])
        os.makedirs(self.path("etc/proxyctl"), exist_ok=True)
        with open(self.path("etc/proxyctl/config.toml"), "w") as f:
            f.write("[completion]\nnames = false\n")
        self.ok("conn", "rename", "de-1", "de-2")
        self.assertFalse(os.path.exists(self.path("run/proxyctl/names")))


if __name__ == "__main__":
    unittest.main()
