"""Core installs, updates and rollbacks with a fake core binary (a shell script)."""
import io
import os
import tempfile
import unittest
import zipfile
from unittest import mock

from proxyctl import geo, net, updates
from proxyctl.cores.base import CoreError
from proxyctl.model import State
from proxyctl.pipeline import ApplyError
from tests.unit.fakes import make_context
from tests.unit.test_xray import state_from_links


def fake_zip(version, run_ok=True, test_ok=True, with_geo=True):
    script = f"""#!/bin/sh
case "$1" in
  version) echo "Xray {version} (fake)";;
  run) if [ "$2" = "-test" ]; then exit {0 if test_ok else 1}; fi; exit {0 if run_ok else 1};;
esac
"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("xray", script)
        if with_geo:
            z.writestr("geosite.dat", geo.build_geosite({"private": [("full", "localhost")]}))
            z.writestr("geoip.dat", geo.build_geoip({"private": ["10.0.0.0/8"]}))
    return buf.getvalue()


class CoreInstallTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ctx = make_context(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_first_install_seeds_geo_and_starts(self):
        state = state_from_links(2)
        msg = updates.install_core(self.ctx, state, fake_zip("1.0.0"))
        self.assertIn("none -> 1.0.0", msg)
        self.assertIn("core restarted", msg)
        self.assertEqual(self.ctx.core.linked_version(), "1.0.0")
        self.assertTrue(os.path.exists(os.path.join(self.ctx.paths.geo, "geosite.dat")))
        self.assertEqual(state.geo["default"].geosite.version, "bundled with xray 1.0.0")
        self.assertTrue(os.path.exists(self.ctx.paths.core_config))
        self.assertIn("proxyctl-core.service", self.ctx.platform.units)

    def test_update_previous_and_rollback(self):
        state = state_from_links(1)
        updates.install_core(self.ctx, state, fake_zip("1.0.0"))
        self.assertIn("already installed", updates.install_core(self.ctx, state,
                                                                fake_zip("1.0.0")))
        updates.install_core(self.ctx, state, fake_zip("1.1.0"))
        core = self.ctx.core
        self.assertEqual((core.linked_version(), core.linked_version("previous")),
                         ("1.1.0", "1.0.0"))
        self.assertEqual(updates.rollback_core(self.ctx), "xray: 1.1.0 -> 1.0.0")
        self.assertEqual((core.linked_version(), core.linked_version("previous")),
                         ("1.0.0", "1.1.0"))

    def test_rejecting_core_not_installed(self):
        state = state_from_links(1)
        updates.install_core(self.ctx, state, fake_zip("1.0.0"))
        with self.assertRaises(CoreError):
            updates.install_core(self.ctx, state, fake_zip("2.0.0", test_ok=False))
        self.assertEqual(self.ctx.core.linked_version(), "1.0.0")
        self.assertEqual(self.ctx.core.versions(), ["1.0.0"])

    def test_core_that_does_not_start_rolls_back(self):
        state = state_from_links(1)
        updates.install_core(self.ctx, state, fake_zip("1.0.0"))
        self.ctx.platform.starts = [False, True]
        with self.assertRaises(ApplyError) as cm:
            updates.install_core(self.ctx, state, fake_zip("2.0.0"))
        self.assertIn("runs again", str(cm.exception))
        self.assertEqual(self.ctx.core.linked_version(), "1.0.0")
        self.assertNotIn("2.0.0", self.ctx.core.versions())

    def test_update_checks_checksum(self):
        state = State()
        rel = ("v3.0.0", {"Xray-linux-64.zip": {"name": "Xray-linux-64.zip",
                                                 "digest": "sha256:" + "0" * 64,
                                                 "browser_download_url": "u"}})
        with mock.patch.object(net, "latest_release", return_value=rel), \
                mock.patch.object(net, "fetch", return_value=fake_zip("3.0.0")), \
                mock.patch.object(updates, "_machine", return_value="x86_64"):
            with self.assertRaises(net.NetError) as cm:
                updates.update_core(self.ctx, state)
        self.assertIn("checksum mismatch", str(cm.exception))
        self.assertFalse(self.ctx.core.installed())

    def test_rollback_without_previous(self):
        with self.assertRaises(CoreError):
            updates.rollback_core(self.ctx)


class GeoInstallTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.ctx = make_context(self.tmp.name)
        self.site = geo.build_geosite({"streaming": [("domain", "example.com")]})

    def tearDown(self):
        self.tmp.cleanup()

    def fetcher(self, body, sha):
        def fake(ctx, url, **kw):
            if url.endswith(".sha256sum"):
                return f"{sha}  extra.dat".encode()
            return body
        return fake

    def test_add_update_remove(self):
        state = State()
        url = "https://example.com/extra.dat"
        with mock.patch.object(net, "fetch", side_effect=self.fetcher(self.site,
                                                                      net.sha256(self.site))):
            lines = updates.install_geo(self.ctx, state, "extra", {"geosite": url})
            self.assertEqual(lines, [f"geo extra geosite: {net.sha256(self.site)[:12]}"])
            self.assertEqual(updates.update_geo(self.ctx, state, ["extra"]),
                             ["geo extra: up to date"])
        path = os.path.join(self.ctx.paths.geo, "geosite-extra.dat")
        self.assertEqual(geo.categories(path), ["streaming"])
        updates.remove_geo(self.ctx, state, "extra")
        self.assertFalse(os.path.exists(path))
        self.assertNotIn("extra", state.geo)

    def test_bad_checksum_and_bad_file(self):
        state = State()
        url = "https://example.com/extra.dat"
        with mock.patch.object(net, "fetch", side_effect=self.fetcher(self.site, "f" * 64)):
            with self.assertRaises(net.NetError):
                updates.install_geo(self.ctx, state, "extra", {"geosite": url})
        html = b"<html>"
        with mock.patch.object(net, "fetch", side_effect=self.fetcher(html, net.sha256(html))):
            with self.assertRaises(geo.GeoError):
                updates.install_geo(self.ctx, state, "extra", {"geosite": url})
        self.assertEqual(state.geo, {})

    def test_route_keeps_source(self):
        from proxyctl.model import Route
        state = State(routes=[Route(["geosite:extra:streaming"], "direct")])
        p = os.path.join(self.tmp.name, "f.dat")
        with open(p, "wb") as f:
            f.write(self.site)
        updates.install_geo(self.ctx, state, "extra", {"geosite": p})
        with self.assertRaises(geo.GeoError):
            updates.remove_geo(self.ctx, state, "extra")
        with self.assertRaises(geo.GeoError):
            updates.remove_geo(self.ctx, state, "default")
