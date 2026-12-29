"""The Debian package (tools/build_deb.py), the maintainer-script hooks and bundles."""
import gzip
import io
import json
import os
import re
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

from proxyctl import bundle, package, tools
from proxyctl.guard import apply as gapply
from tests.unit.fakes import make_context
from tests.unit.test_updates import fake_zip
from tests.unit.test_xray import state_from_links

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def read_ar(data):
    assert data[:8] == b"!<arch>\n"
    i, out = 8, {}
    while i < len(data):
        head = data[i:i + 60]
        name, size = head[:16].decode().strip(), int(head[48:58])
        out[name] = data[i + 60:i + 60 + size]
        i += 60 + size + (size % 2)
    return out


class BuildDebTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, os.path.join(ROOT, "tools"))
        import build_deb
        cls.bd = build_deb
        cls.tmp = tempfile.TemporaryDirectory()
        with mock.patch.dict(os.environ, {"SOURCE_DATE_EPOCH": "1700000000"}):
            cls.path = build_deb.build(cls.tmp.name, "0.1.0")
            with open(cls.path, "rb") as f:
                cls.data = f.read()
            cls.again = build_deb.build(os.path.join(cls.tmp.name, "b"), "0.1.0")
        cls.ar = read_ar(cls.data)

    @classmethod
    def tearDownClass(cls):
        sys.path.remove(os.path.join(ROOT, "tools"))
        cls.tmp.cleanup()

    def members(self, name):
        with tarfile.open(fileobj=io.BytesIO(self.ar[name]), mode="r:gz") as t:
            return {m.name: (m, t.extractfile(m).read() if m.isfile() else None)
                    for m in t.getmembers()}

    def test_layout(self):
        self.assertEqual(list(self.ar), ["debian-binary", "control.tar.gz", "data.tar.gz"])
        self.assertTrue(self.path.endswith("proxyctl_0.1.0_all.deb"))
        data = self.members("data.tar.gz")
        self.assertEqual(data["./usr/bin/proxyctl"][0].mode, 0o755)
        man = [n for n in os.listdir(os.path.join(ROOT, "docs", "man")) if n.endswith(".8")]
        for n in man:
            page = data[f"./usr/share/man/man8/{n}.gz"][1]
            with open(os.path.join(ROOT, "docs", "man", n), "rb") as f:
                self.assertEqual(gzip.decompress(page), f.read())
        for dest in self.bd.COMPLETIONS.values():
            self.assertIn("./" + dest, data)
        self.assertIn("./usr/share/proxyctl/proxyctl/data/presets/iran.toml", data)
        self.assertIn("./usr/share/proxyctl/proxyctl/cli/__init__.py", data)
        self.assertFalse(any("__pycache__" in n for n in data))
        self.assertTrue(all(m.uid == 0 and m.gid == 0 for m, _ in data.values()))

    def test_guides_and_their_links(self):
        # README's links into docs/ must work in /usr/share/doc/proxyctl, with no internet
        data = self.members("data.tar.gz")
        base = "./usr/share/doc/proxyctl/"
        guides = sorted(n for n in os.listdir(os.path.join(ROOT, "docs")) if n.endswith(".md"))
        for n in guides:
            with open(os.path.join(ROOT, "docs", n), "rb") as f:
                self.assertEqual(data[base + "docs/" + n][1], f.read(), n)
        for n in ("README.md", "CHANGELOG.md", "LICENSE", "copyright"):
            self.assertIn(base + n, data)
        pages = [p for p in data if p.startswith(base) and p.endswith(".md")]
        self.assertGreater(len(pages), len(guides))
        checked = 0
        for page in pages:
            text = data[page][1].decode()
            for target in re.findall(r"\]\(([^)\s]+)\)", text):
                if re.match(r"[a-z]+:", target) or target.startswith("#"):
                    continue
                path = os.path.normpath(os.path.join(os.path.dirname(page),
                                                     target.split("#")[0]))
                self.assertIn("./" + path, data, f"{page} links to {target}")
                checked += 1
        self.assertGreater(checked, 20)

    def test_control(self):
        ctrl = self.members("control.tar.gz")
        text = ctrl["./control"][1].decode()
        self.assertIn("Version: 0.1.0\n", text)
        self.assertIn("Architecture: all\n", text)
        self.assertIn("Depends: python3 (>= 3.11)", text)
        self.assertNotIn("@", text.replace("proxyctl@example.com", ""))
        for script in ("postinst", "prerm", "postrm"):
            self.assertEqual(ctrl[f"./{script}"][0].mode, 0o755)
        sums = ctrl["./md5sums"][1].decode()
        self.assertIn("  usr/bin/proxyctl\n", sums)

    def test_reproducible(self):
        with open(self.again, "rb") as f:
            self.assertEqual(f.read(), self.data)

    def test_versions(self):
        self.assertEqual(bundle.deb_version("0.1.0.dev0"), "0.1.0~dev0")
        self.assertEqual(bundle.deb_version("1.2.0rc1"), "1.2.0~rc1")
        self.assertEqual(bundle.deb_version("1.2.0"), "1.2.0")


class HookTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ctx = make_context(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_configure_without_anything(self):
        self.assertEqual(package.configure(self.ctx), [])
        self.assertEqual([c for c in self.ctx.platform.calls if c[0] == "restart"], [])

    def test_configure_restarts_a_running_core_only(self):
        from proxyctl import updates
        state = state_from_links(2)
        updates.install_core(self.ctx, state, fake_zip("1.0.0"))
        self.ctx.store.save(state)
        plat = self.ctx.platform
        plat.active = False
        n = len(plat.calls)
        package.configure(self.ctx, "0.0.1")
        self.assertNotIn(("restart", "proxyctl-core.service"), plat.calls[n:])
        plat.active = True
        n = len(plat.calls)
        lines = package.configure(self.ctx, "0.0.1")
        self.assertIn(("restart", "proxyctl-core.service"), plat.calls[n:], lines)

    def test_configure_refreshes_guard_that_is_on(self):
        os.makedirs(self.ctx.paths.run, exist_ok=True)
        gapply._write_json(gapply.Where(self.ctx.paths).applied, {"policy": {"x": 1}})
        with mock.patch.object(gapply, "refresh", return_value=(["guard refreshed"], [])) as r:
            lines = package.configure(self.ctx)
        r.assert_called_once()
        self.assertIn("guard: guard refreshed", lines)

    def test_configure_never_drops_guard_on_failure(self):
        os.makedirs(self.ctx.paths.run, exist_ok=True)
        gapply._write_json(gapply.Where(self.ctx.paths).applied, {"policy": {"x": 1}})
        with mock.patch.object(gapply, "refresh", side_effect=gapply.GuardError("nft refuses")):
            lines = package.configure(self.ctx)
        self.assertTrue(any("stays on" in x for x in lines), lines)
        self.assertNotIn(("nft-remove", "proxyctl"), self.ctx.platform.calls)

    def test_remove_turns_tools_and_guard_off(self):
        shell = tools.get(self.ctx, "shell")
        shell.on()
        env = self.ctx.paths.under("etc/environment")
        with open(env) as f:
            self.assertIn("https_proxy", f.read())
        lines = package.remove(self.ctx)
        with open(env) as f:
            self.assertNotIn("https_proxy", f.read())
        self.assertEqual(tools.base.records(self.ctx.paths), {})
        calls = self.ctx.platform.calls
        self.assertIn(("nft-remove", "proxyctl"), calls)
        self.assertIn(("stop", "proxyctl-core.service"), calls)
        self.assertIn(("disable", "proxyctl-guard.service"), calls)
        self.assertTrue(any("tools shell" in x for x in lines), lines)


class BundleTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = self.tmp.name
        self.src = make_context(os.path.join(root, "src"))
        self.dst = make_context(os.path.join(root, "dst"))
        self.deb = os.path.join(root, bundle.deb_name())
        with open(self.deb, "wb") as f:
            f.write(b"!<arch>\nnot really")
        self.file = os.path.join(root, "b.tar")

    def tearDown(self):
        self.tmp.cleanup()

    def make(self, **kw):
        from proxyctl import updates
        state = state_from_links(2)
        updates.install_core(self.src, state, fake_zip("1.0.0"))
        return bundle.create(self.src, state, self.file, deb=self.deb, **kw)

    def test_create_and_apply_with_connections(self):
        lines = self.make(with_connections=True)
        self.assertIn("core: xray 1.0.0", lines)
        self.assertEqual(os.stat(self.file).st_mode & 0o777, 0o600)
        with tarfile.open(self.file) as t:
            names = t.getnames()
        self.assertIn(bundle.deb_name(), names)
        self.assertIn("state.json", names)
        state = self.dst.store.load()
        lines = bundle.apply(self.dst, state, self.file)
        self.assertEqual(state.names(), ["DE-1", "NL-reality"])
        self.assertEqual(self.dst.core.linked_version(), "1.0.0")
        self.assertTrue(os.path.exists(os.path.join(self.dst.paths.geo, "geosite.dat")))
        self.assertIn("geo default: installed", lines)
        self.assertTrue(self.dst.store.exists())   # apply saved through the pipeline

    def test_without_connections(self):
        self.make()
        with tarfile.open(self.file) as t:
            self.assertNotIn("state.json", t.getnames())
            meta = json.loads(t.extractfile("bundle.json").read())
        self.assertIsNone(meta["state"])
        state = self.dst.store.load()
        bundle.apply(self.dst, state, self.file)
        self.assertEqual(state.connections, [])
        self.assertEqual(self.dst.core.linked_version(), "1.0.0")

    def test_keeps_the_targets_connections(self):
        self.make(with_connections=True)
        state = state_from_links(1)
        lines = bundle.apply(self.dst, state, self.file)
        self.assertEqual(state.names(), ["DE-1"])
        self.assertTrue(any("not taken" in x for x in lines), lines)

    def test_tampered_or_foreign(self):
        self.make()
        with tarfile.open(self.file) as t:
            meta = json.loads(t.extractfile("bundle.json").read())
            members = {m.name: t.extractfile(m).read() for m in t.getmembers()}
        members[meta["core"]["file"]] = b"other"
        with tarfile.open(self.file, "w") as t:
            for name, data in members.items():
                info = tarfile.TarInfo(name)
                info.size = len(data)
                t.addfile(info, io.BytesIO(data))
        with self.assertRaises(bundle.BundleError):
            bundle.apply(self.dst, self.dst.store.load(), self.file)
        with mock.patch.object(bundle, "local_arch", return_value="riscv64"):
            self.make()
        with self.assertRaises(bundle.BundleError):
            bundle.apply(self.dst, self.dst.store.load(), self.file)

    def test_needs_the_deb(self):
        with self.assertRaises(bundle.BundleError):
            bundle.find_deb(cwd=self.tmp.name + "/nowhere")
        os.unlink(self.deb)
        with self.assertRaises(bundle.BundleError):
            bundle.find_deb(self.deb)


if __name__ == "__main__":
    unittest.main()


class CliPackageTest(unittest.TestCase):
    """bundle and package-hook through main(), with FakePlatform."""

    def setUp(self):
        from tests.unit.test_cli import CliTest
        self.cli = CliTest("test_add_list_json")
        self.cli.setUp()
        self.addCleanup(self.cli.tearDown)

    def test_hook_is_hidden_and_quiet(self):
        out = self.cli.ok("--help")
        self.assertNotIn("package-hook", out)
        self.assertEqual(self.cli.ok("package-hook", "configure"), "")
        os.makedirs(os.path.join(self.cli.root, "etc/proxyctl"), exist_ok=True)
        with open(os.path.join(self.cli.root, "etc/proxyctl/config.toml"), "w") as f:
            f.write("not toml [")
        out = self.cli.ok("package-hook", "configure", "0.0.1")
        self.assertIn("config.toml cannot be read", out)
        self.cli.ok("package-hook", "remove")

    def test_bundle_without_deb_fails_cleanly(self):
        rc, _, err = self.cli.run_cli("bundle", "create", os.path.join(self.cli.root, "b.tar"),
                                      "--deb", "/nonexistent.deb")
        self.assertEqual(rc, 1, err)
        self.assertIn("nonexistent.deb", err)
